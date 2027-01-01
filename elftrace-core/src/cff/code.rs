//! The instructions of one function, sorted by what they do to control flow.

use capstone::prelude::*;

/// The instruction sets the pass reads. ARM and Thumb are chosen per function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    A64,
    A32,
    Thumb,
    X64,
    X86,
}

impl Arch {
    pub fn of(e_machine: u32, thumb: bool) -> Result<Arch, String> {
        match e_machine {
            183 => Ok(Arch::A64),
            40 if thumb => Ok(Arch::Thumb),
            40 => Ok(Arch::A32),
            62 => Ok(Arch::X64),
            3 => Ok(Arch::X86),
            other => Err(format!(
                "control flow recovery reads AArch64, ARM, x86-64 and i386 code; this file is {}",
                crate::elf_parser::arch_name(other)
            )),
        }
    }

    pub fn e_machine(self) -> u32 {
        match self {
            Arch::A64 => 183,
            Arch::A32 | Arch::Thumb => 40,
            Arch::X64 => 62,
            Arch::X86 => 3,
        }
    }

    pub fn is_x86(self) -> bool {
        matches!(self, Arch::X64 | Arch::X86)
    }

    pub fn is_arm32(self) -> bool {
        matches!(self, Arch::A32 | Arch::Thumb)
    }
}

/// A condition on the flags, numbered as the processor numbers it: ARM's
/// `eq`..`le` (0..13) or x86's `o`..`g` (0..15). Both pair a condition with its
/// opposite in the lowest bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cond(pub u8);

const ARM_CONDS: [&str; 14] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
];
const X86_CONDS: [&str; 16] = [
    "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g",
];

impl Cond {
    pub fn arm(name: &str) -> Option<Cond> {
        let name = match name {
            "cs" => "hs",
            "cc" => "lo",
            other => other,
        };
        ARM_CONDS
            .iter()
            .position(|c| *c == name)
            .map(|at| Cond(at as u8))
    }

    pub fn x86(name: &str) -> Option<Cond> {
        let name = match name {
            "c" | "nae" => "b",
            "nc" | "nb" => "ae",
            "z" => "e",
            "nz" => "ne",
            "na" => "be",
            "nbe" => "a",
            "pe" => "p",
            "po" => "np",
            "nge" => "l",
            "nl" => "ge",
            "ng" => "le",
            "nle" => "g",
            other => other,
        };
        X86_CONDS
            .iter()
            .position(|c| *c == name)
            .map(|at| Cond(at as u8))
    }

    pub fn name(self, arch: Arch) -> &'static str {
        let table: &[&str] = if arch.is_x86() {
            &X86_CONDS
        } else {
            &ARM_CONDS
        };
        table.get(self.0 as usize).copied().unwrap_or("?")
    }

    pub fn opposite(self) -> Cond {
        Cond(self.0 ^ 1)
    }

    /// Whether the condition holds for the flags register (`NZCV`, `CPSR` or
    /// `EFLAGS`).
    pub fn holds(self, arch: Arch, flags: u64) -> bool {
        let bit = |at: u32| flags >> at & 1 != 0;
        let base = if arch.is_x86() {
            let (cf, pf, zf, sf, of) = (bit(0), bit(2), bit(6), bit(7), bit(11));
            match self.0 >> 1 {
                0 => of,
                1 => cf,
                2 => zf,
                3 => cf || zf,
                4 => sf,
                5 => pf,
                6 => sf != of,
                _ => zf || sf != of,
            }
        } else {
            let (n, z, c, v) = (bit(31), bit(30), bit(29), bit(28));
            match self.0 >> 1 {
                0 => z,
                1 => c,
                2 => n,
                3 => v,
                4 => c && !z,
                5 => n == v,
                _ => !z && n == v,
            }
        };
        // x86 numbers the negated form second everywhere; ARM does too.
        base != (self.0 & 1 != 0)
    }

    /// `flags` with its condition bits replaced so that this condition has the
    /// wanted value. Other bits are kept.
    pub fn set(self, arch: Arch, flags: u64, wanted: bool) -> u64 {
        let base = wanted != (self.0 & 1 != 0);
        if arch.is_x86() {
            const CF: u64 = 1;
            const PF: u64 = 1 << 2;
            const ZF: u64 = 1 << 6;
            const SF: u64 = 1 << 7;
            const OF: u64 = 1 << 11;
            let cleared = flags & !(CF | PF | ZF | SF | OF);
            let on = match self.0 >> 1 {
                0 => OF,
                1 | 3 => CF,
                2 | 7 => ZF,
                4 | 6 => SF,
                _ => PF,
            };
            cleared | if base { on } else { 0 }
        } else {
            const N: u64 = 1 << 31;
            const Z: u64 = 1 << 30;
            const C: u64 = 1 << 29;
            const V: u64 = 1 << 28;
            let cleared = flags & !(N | Z | C | V);
            let bits = match (self.0 >> 1, base) {
                (0, true) => Z,
                (1, true) | (4, true) => C,
                (2, true) => N,
                (3, true) => V,
                (5, false) => N,
                (6, false) => Z,
                _ => 0,
            };
            cleared | bits
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Other,
    /// A jump; no target for an indirect one.
    Jump(Option<u64>),
    /// A jump decided by a register (`cbz`, `tbnz`, `jecxz`).
    Test {
        target: u64,
    },
    Call(Option<u64>),
    Return,
    /// Always runs, and picks its result by the flags: `csel`, `cmov`, `set`.
    Select(Cond),
    /// Thumb `it`: says which of the next instructions are predicated.
    It,
    /// Execution cannot go on (`brk`, `udf`, `ud2`).
    Trap,
}

/// A memory operand as the disassembler sees it: a base and an optional index
/// register, the displacement, and the shift or scale applied to the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mem {
    pub base: Option<String>,
    pub index: Option<String>,
    pub disp: i64,
    pub scale: u64,
}

#[derive(Debug, Clone)]
pub struct Ins {
    pub address: u64,
    pub size: u8,
    pub kind: Kind,
    /// The instruction happens only when this holds: `b.eq`, `jne`, or an ARM
    /// predicated instruction.
    pub predicate: Option<Cond>,
    /// Leaves the flags different. True when in doubt.
    pub sets_flags: bool,
    pub mnemonic: String,
    pub operands: String,
    /// Every register it reads and writes, as the disassembler knows them:
    /// also those the operands do not show, such as a base that is moved on.
    pub reads: Vec<String>,
    pub writes: Vec<String>,
    /// The memory operand, when it has one.
    pub mem: Option<Mem>,
}

impl Ins {
    pub fn next(&self) -> u64 {
        self.address + u64::from(self.size)
    }

    /// The operands, split at the commas that are not inside brackets.
    pub fn parts(&self) -> Vec<&str> {
        split_operands(&self.operands)
    }

    /// A jump to a known place that is always taken.
    pub fn plain_jump(&self) -> Option<u64> {
        match (self.kind, self.predicate) {
            (Kind::Jump(target), None) => target,
            _ => None,
        }
    }
}

pub fn split_operands(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut start) = (0i32, 0);
    for (at, c) in text.char_indices() {
        match c {
            '[' | '{' => depth += 1,
            ']' | '}' => depth -= 1,
            ',' if depth <= 0 => {
                parts.push(text[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
    }
    let last = text[start..].trim();
    if !last.is_empty() {
        parts.push(last);
    }
    parts
}

/// Decode `bytes`, which start at `address`. Undecodable words (tables kept
/// among ARM code) become `.byte` rows that nothing is expected to run.
pub fn decode(arch: Arch, bytes: &[u8], address: u64) -> Result<Vec<Ins>, String> {
    let cs = crate::disasm::build_capstone(arch.e_machine(), arch == Arch::Thumb, true)?;
    let listing = cs
        .disasm_all(bytes, address)
        .map_err(|e| format!("disassembly failed: {e}"))?;
    let mut out = Vec::with_capacity(listing.len());
    for insn in listing.iter() {
        let mnemonic = insn.mnemonic().unwrap_or("").to_string();
        let operands = insn.op_str().unwrap_or("").to_string();
        // The last operand: `tbz w0, #0, #0x4000` has an immediate before it.
        let target = || {
            crate::disasm::jump_target(&operands)
                .or_else(|| crate::disasm::detail_branch_target(&cs, insn))
        };
        let (kind, predicate, sets_flags) = match arch {
            Arch::A64 => a64(&mnemonic, &operands, &target),
            Arch::A32 | Arch::Thumb => {
                let cond = arm_condition(&cs, insn);
                arm32(&mnemonic, &operands, &target, cond)
            }
            Arch::X64 | Arch::X86 => x86(&mnemonic, &target),
        };
        let (reads, mut writes) = registers(&cs, arch, insn);
        // Capstone has a compare write its first operand.
        if only_compares(arch, &mnemonic) {
            writes.clear();
        }
        let mem = memory(&cs, arch, insn, &operands);
        out.push(Ins {
            address: insn.address(),
            size: insn.bytes().len() as u8,
            kind,
            predicate,
            sets_flags,
            mnemonic,
            operands,
            reads,
            writes,
            mem,
        });
    }
    Ok(out)
}

/// A register name as this module writes it, including frame and PC names
/// that [super::shape::register] leaves alone or rejects.
fn mem_register(arch: Arch, name: &str) -> Option<String> {
    let lower = name.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "rip" | "eip" | "pc" | "sp" | "rsp" | "esp") {
        return Some(lower);
    }
    super::shape::register(arch, &lower)
}

/// The memory operand an instruction reads or writes, if any.
fn memory(cs: &Capstone, arch: Arch, insn: &capstone::Insn, operands: &str) -> Option<Mem> {
    let detail = cs.insn_detail(insn).ok()?;
    let arch_detail = detail.arch_detail();
    let (base_id, index_id, disp, scale) = match arch {
        Arch::A64 => {
            let arm = arch_detail.arm64()?;
            let mut found = None;
            for op in arm.operands() {
                if let capstone::arch::arm64::Arm64OperandType::Mem(mem) = op.op_type {
                    found = Some((mem.base(), mem.index(), i64::from(mem.disp()), 0u64));
                    break;
                }
            }
            found?
        }
        Arch::A32 | Arch::Thumb => {
            let arm = arch_detail.arm()?;
            let mut found = None;
            for op in arm.operands() {
                if let capstone::arch::arm::ArmOperandType::Mem(mem) = op.op_type {
                    found = Some((mem.base(), mem.index(), i64::from(mem.disp()), 0u64));
                    break;
                }
            }
            found?
        }
        Arch::X64 | Arch::X86 => {
            let x86 = arch_detail.x86()?;
            let mut found = None;
            for op in x86.operands() {
                if let capstone::arch::x86::X86OperandType::Mem(mem) = op.op_type {
                    found = Some((
                        mem.base(),
                        mem.index(),
                        i64::from(mem.disp()),
                        mem.scale().max(1) as u64,
                    ));
                    break;
                }
            }
            found?
        }
    };
    let base = cs
        .reg_name(base_id)
        .filter(|name| !name.is_empty())
        .and_then(|name| mem_register(arch, &name));
    let mut index = cs
        .reg_name(index_id)
        .filter(|name| !name.is_empty())
        .and_then(|name| mem_register(arch, &name));
    let mut scale = if scale > 0 { scale } else { 1 };
    // ARM keeps the shift of an indexed access in the operand text, outside
    // the memory structure. Parse it there, and the index too when Capstone
    // left it out of the structure.
    if !arch.is_x86() {
        if let Some(inner) = operands
            .split_once('[')
            .and_then(|(_, rest)| rest.split_once(']'))
            .map(|(inside, _)| inside)
        {
            let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
            if index.is_none() && parts.len() >= 2 {
                let candidate = parts[1].split_whitespace().next().unwrap_or("");
                index = mem_register(arch, candidate);
            }
            if let Some(shift) = parts.iter().skip(2).find_map(|part| {
                let lower = part.to_ascii_lowercase();
                let (name, amount) = lower.split_once(' ')?;
                let amount = amount.trim().trim_start_matches('#');
                let value: u32 = if let Some(hex) = amount.strip_prefix("0x") {
                    u32::from_str_radix(hex, 16).ok()?
                } else {
                    amount.parse().ok()?
                };
                matches!(
                    name,
                    "lsl" | "uxtw" | "sxtw" | "uxtb" | "sxtb" | "uxth" | "sxth"
                )
                .then_some(1u64 << value.min(6))
            }) {
                scale = shift;
            } else if let Some(second) = parts.get(1) {
                // Older ARM syntax writes the shift beside the index.
                if let Some((_, shift)) = second.split_once(',') {
                    let lower = shift.trim().to_ascii_lowercase();
                    if let Some(amount) = lower.strip_prefix("lsl ") {
                        let amount = amount.trim_start_matches('#');
                        let value = if let Some(hex) = amount.strip_prefix("0x") {
                            u32::from_str_radix(hex, 16).ok()
                        } else {
                            amount.parse::<u32>().ok()
                        };
                        if let Some(value) = value {
                            scale = 1u64 << value.min(6);
                        }
                    }
                }
            }
        }
    }
    Some(Mem {
        base,
        index,
        disp,
        scale: scale.max(1),
    })
}

/// The registers read and written, by their names here. Flags, the program
/// counter and others that hold no value of the program's are left out.
fn registers(cs: &Capstone, arch: Arch, insn: &capstone::Insn) -> (Vec<String>, Vec<String>) {
    let Ok(detail) = cs.insn_detail(insn) else {
        return Default::default();
    };
    let names = |ids: &[capstone::RegId]| {
        ids.iter()
            .filter_map(|&id| cs.reg_name(id))
            .filter_map(|name| super::shape::register(arch, &name))
            .filter(|name| name != "pc")
            .collect()
    };
    (names(detail.regs_read()), names(detail.regs_write()))
}

fn only_compares(arch: Arch, mnemonic: &str) -> bool {
    match arch {
        // With any condition, as in `cmpne`.
        Arch::A32 | Arch::Thumb => ["cmp", "cmn", "tst", "teq"]
            .iter()
            .any(|m| mnemonic.starts_with(m)),
        _ => matches!(
            mnemonic,
            "cmp"
                | "cmn"
                | "tst"
                | "ccmp"
                | "ccmn"
                | "test"
                | "bt"
                | "cbz"
                | "cbnz"
                | "tbz"
                | "tbnz"
        ),
    }
}

type Read = (Kind, Option<Cond>, bool);

fn a64(mnemonic: &str, operands: &str, target: &dyn Fn() -> Option<u64>) -> Read {
    if let Some(cond) = mnemonic.strip_prefix("b.") {
        // `b.al` has no condition.
        return (Kind::Jump(target()), Cond::arm(cond), false);
    }
    let sets = matches!(
        mnemonic,
        "cmp"
            | "cmn"
            | "tst"
            | "adds"
            | "subs"
            | "ands"
            | "bics"
            | "negs"
            | "adcs"
            | "sbcs"
            | "ngcs"
            | "ccmp"
            | "ccmn"
            | "fcmp"
            | "fcmpe"
            | "fccmp"
            | "fccmpe"
            | "msr"
            | "bl"
            | "blr"
            | "blraa"
            | "blrab"
            | "blraaz"
            | "blrabz"
            | "svc"
    );
    let kind = match mnemonic {
        "b" => Kind::Jump(target()),
        "br" | "braa" | "brab" | "braaz" | "brabz" => Kind::Jump(None),
        "bl" => Kind::Call(target()),
        "blr" | "blraa" | "blrab" | "blraaz" | "blrabz" => Kind::Call(None),
        "ret" | "retaa" | "retab" => Kind::Return,
        "cbz" | "cbnz" | "tbz" | "tbnz" => {
            target().map_or(Kind::Trap, |target| Kind::Test { target })
        }
        "csel" | "csinc" | "csinv" | "csneg" | "cset" | "csetm" | "cinc" | "cinv" | "cneg"
        | "fcsel" | "ccmp" | "ccmn" | "fccmp" | "fccmpe" => operands
            .rsplit(',')
            .next()
            .and_then(|last| Cond::arm(last.trim()))
            .map_or(Kind::Other, Kind::Select),
        "brk" | "hlt" | "udf" => Kind::Trap,
        _ => Kind::Other,
    };
    (kind, None, sets)
}

/// The condition of an ARM instruction, `None` for the always-executed ones.
fn arm_condition(cs: &Capstone, insn: &capstone::Insn) -> Option<Cond> {
    use capstone::arch::arm::ArmCC;
    let detail = cs.insn_detail(insn).ok()?;
    let arch = detail.arch_detail();
    let arm = arch.arm()?;
    Some(Cond(match arm.cc() {
        ArmCC::ARM_CC_EQ => 0,
        ArmCC::ARM_CC_NE => 1,
        ArmCC::ARM_CC_HS => 2,
        ArmCC::ARM_CC_LO => 3,
        ArmCC::ARM_CC_MI => 4,
        ArmCC::ARM_CC_PL => 5,
        ArmCC::ARM_CC_VS => 6,
        ArmCC::ARM_CC_VC => 7,
        ArmCC::ARM_CC_HI => 8,
        ArmCC::ARM_CC_LS => 9,
        ArmCC::ARM_CC_GE => 10,
        ArmCC::ARM_CC_LT => 11,
        ArmCC::ARM_CC_GT => 12,
        ArmCC::ARM_CC_LE => 13,
        _ => return None,
    }))
}

fn arm32(
    mnemonic: &str,
    operands: &str,
    target: &dyn Fn() -> Option<u64>,
    cond: Option<Cond>,
) -> Read {
    let full = mnemonic.trim_end_matches(".w").trim_end_matches(".n");
    if full.starts_with("it") && full[2..].chars().all(|c| c == 't' || c == 'e') {
        return (Kind::It, None, false);
    }
    // The name without its condition suffix.
    let base = match cond {
        Some(c) => {
            let suffix = ARM_CONDS[c.0 as usize];
            full.strip_suffix(suffix).unwrap_or(full)
        }
        None => full,
    };
    // Whether the flags may differ afterwards; the runner keeps them for the
    // predicated short forms, which set them only outside an `it` block.
    let sets = matches!(
        base,
        "cmp" | "cmn" | "tst" | "teq" | "vmrs" | "msr" | "bl" | "blx" | "svc"
    ) || (cond.is_none()
        && matches!(
            base,
            "adds"
                | "subs"
                | "movs"
                | "ands"
                | "orrs"
                | "eors"
                | "lsls"
                | "lsrs"
                | "asrs"
                | "muls"
                | "mvns"
                | "bics"
                | "rsbs"
                | "adcs"
                | "sbcs"
                | "negs"
                | "rors"
                | "rrxs"
                | "orns"
        ));
    let kind = match base {
        "b" => target().map_or(Kind::Trap, |to| Kind::Jump(Some(to))),
        "bl" | "blx" => Kind::Call(target()),
        "bx" if operands == "lr" => Kind::Return,
        "bx" | "bxj" | "tbb" | "tbh" => Kind::Jump(None),
        "cbz" | "cbnz" => target().map_or(Kind::Trap, |target| Kind::Test { target }),
        "udf" | "bkpt" | "trap" => Kind::Trap,
        _ if crate::disasm::is_return(base, operands) => Kind::Return,
        _ if crate::decompiler::analysis::writes_pc(base, operands) => Kind::Jump(None),
        _ => Kind::Other,
    };
    (kind, cond, sets)
}

fn x86(mnemonic: &str, target: &dyn Fn() -> Option<u64>) -> Read {
    let name = mnemonic
        .trim_start_matches("notrack ")
        .trim_start_matches("bnd ");
    let mut predicate = None;
    let kind = if name == "jmp" {
        Kind::Jump(target())
    } else if matches!(
        name,
        "jcxz" | "jecxz" | "jrcxz" | "loop" | "loope" | "loopne"
    ) {
        target().map_or(Kind::Trap, |target| Kind::Test { target })
    } else if let Some(cond) = name.strip_prefix('j').and_then(Cond::x86) {
        predicate = Some(cond);
        Kind::Jump(target())
    } else if name == "call" {
        Kind::Call(target())
    } else if matches!(name, "ret" | "retf") {
        Kind::Return
    } else if let Some(cond) = name
        .strip_prefix("cmov")
        .or_else(|| name.strip_prefix("set"))
        .and_then(Cond::x86)
    {
        Kind::Select(cond)
    } else if matches!(name, "ud2" | "hlt" | "int3") {
        Kind::Trap
    } else {
        Kind::Other
    };
    let keeps = name.starts_with("mov")
        || name.starts_with("cmov")
        || name.starts_with("set")
        || name.starts_with('j')
        || matches!(
            name,
            "lea"
                | "push"
                | "pop"
                | "nop"
                | "endbr64"
                | "endbr32"
                | "cdq"
                | "cqo"
                | "cbw"
                | "cwde"
                | "cdqe"
                | "bswap"
                | "not"
                | "xchg"
                | "ret"
        );
    (kind, predicate, !keeps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_condition_can_be_set_and_cleared() {
        for arch in [Arch::A64, Arch::X64] {
            let count = if arch.is_x86() { 16 } else { 14 };
            for code in 0..count {
                for wanted in [false, true] {
                    for start in [0, u64::from(u32::MAX)] {
                        let cond = Cond(code);
                        let flags = cond.set(arch, start, wanted);
                        assert_eq!(cond.holds(arch, flags), wanted, "{arch:?} {code}");
                        assert_eq!(cond.opposite().holds(arch, flags), !wanted);
                    }
                }
            }
        }
    }

    /// Writes the first operand does not show: a base moved on by the access,
    /// a list of registers, and the fixed registers of x86.
    #[test]
    fn hidden_register_writes_are_known() {
        let check = |arch: Arch, bytes: &[u8], written: &[&str]| {
            let ins = &decode(arch, bytes, 0x1000).unwrap()[0];
            for name in written {
                assert!(
                    ins.writes.iter().any(|w| w == name),
                    "{arch:?} {} {}: {name} not in {:?}",
                    ins.mnemonic,
                    ins.operands,
                    ins.writes
                );
            }
        };
        let word = |w: u32| w.to_le_bytes();
        // ldrb w8, [x26], #1
        check(Arch::A64, &word(0x3840_1748), &["x8", "x26"]);
        // str x1, [x2, #8]!
        check(Arch::A64, &word(0xf800_8c41), &["x2"]);
        // ldp x0, x1, [x3], #16
        check(Arch::A64, &word(0xa8c1_0460), &["x0", "x1", "x3"]);
        // ldr r0, [r1], #4; ldm r0!, {r1, r2}; ldm r0, {r4, r5}
        check(Arch::A32, &word(0xe491_0004), &["r0", "r1"]);
        check(Arch::A32, &word(0xe8b0_0006), &["r0", "r1", "r2"]);
        check(Arch::A32, &word(0xe890_0030), &["r4", "r5"]);
        // ldr r0, [r1], #4; ldm r0!, {r1, r2}
        check(Arch::Thumb, &[0x51, 0xf8, 0x04, 0x0b], &["r0", "r1"]);
        check(Arch::Thumb, &[0x06, 0xc8], &["r0", "r1", "r2"]);
        // mul ecx; cdq; rep movsb; idiv esi
        check(Arch::X64, &[0xf7, 0xe1], &["rax", "rdx"]);
        check(Arch::X64, &[0x99], &["rdx"]);
        check(Arch::X64, &[0xf3, 0xa4], &["rsi", "rdi", "rcx"]);
        check(Arch::X64, &[0xf7, 0xfe], &["rax", "rdx"]);
    }

    /// A compare or a plain store gives no register a value.
    #[test]
    fn compares_and_stores_write_no_register() {
        let check = |arch: Arch, bytes: &[u8]| {
            let ins = &decode(arch, bytes, 0x1000).unwrap()[0];
            assert!(
                ins.writes.is_empty(),
                "{arch:?} {} {}: {:?}",
                ins.mnemonic,
                ins.operands,
                ins.writes
            );
        };
        let word = |w: u32| w.to_le_bytes();
        // cmp w19, w10; tst w0, #1; str w1, [x2]
        check(Arch::A64, &word(0x6b0a_027f));
        check(Arch::A64, &word(0x7200_001f));
        check(Arch::A64, &word(0xb900_0041));
        // cmp r0, r1; cmpne r0, r1; tst r0, #1; str r0, [r1]
        check(Arch::A32, &word(0xe150_0001));
        check(Arch::A32, &word(0x1150_0001));
        check(Arch::A32, &word(0xe310_0001));
        check(Arch::A32, &word(0xe581_0000));
        check(Arch::Thumb, &[0x88, 0x42]);
        // cmp eax, ecx; test eax, eax; mov [rbp-4], eax
        check(Arch::X64, &[0x39, 0xc8]);
        check(Arch::X64, &[0x85, 0xc0]);
        check(Arch::X64, &[0x89, 0x45, 0xfc]);
    }

    #[test]
    fn operands_split_outside_brackets() {
        assert_eq!(split_operands("w8, [sp, #0xc]"), vec!["w8", "[sp, #0xc]"]);
        assert_eq!(split_operands(""), Vec::<&str>::new());
    }
}
