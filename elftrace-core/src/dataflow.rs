//! Per-function data-flow / value tracking ("Trace Value").
//!
//! Given a register or stack slot and the instruction that reads it, the tracker
//! walks the definition chain backwards to the value's origin and forwards to
//! every use inside the function, and reports both as an ordered timeline.
//! Capstone operand detail supplies the register reads/writes and the memory
//! operands; the slicing itself is pure so it can be tested on decoded words.
//!
//! Scope: AArch64, ARM32/Thumb, x86-64 and x86, the targets the app analyses.
//! Any other machine reports a single clean "unsupported" message instead of a
//! half-resolved timeline.

use crate::elf_parser::ElfContext;
use capstone::arch::arm::ArmOperandType;
use capstone::arch::arm64::Arm64OperandType;
use capstone::arch::x86::X86OperandType;
use capstone::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const AARCH64: u32 = 183;
const ARM32: u32 = 40;
const X86_64: u32 = 62;
const X86: u32 = 3;

/// Stack and frame bases whose slots are tracked through the store that filled
/// them: `sp`/`x29` on AArch64, `r11`/`r7` on ARM32, `rsp`/`rbp` on x86.
const STACK_BASES: [&str; 8] = ["sp", "x29", "r11", "r7", "rsp", "rbp", "esp", "ebp"];

/// One point in a value's lifetime.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceStep {
    pub address: u64,
    /// `origin`, `modify`, `use`, `call_arg` or `return`.
    pub role: String,
    pub instruction: String,
    pub note: String,
}

/// The whole answer for one traced value.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceValueReport {
    pub function_address: u64,
    pub function_name: String,
    pub target: String,
    pub origin: String,
    /// General-purpose registers the function touches, for the UI's chips.
    pub registers: Vec<String>,
    pub steps: Vec<TraceStep>,
    pub error: Option<String>,
}

impl TraceValueReport {
    fn failed(function_address: u64, target: &str, message: impl Into<String>) -> Self {
        TraceValueReport {
            function_address,
            function_name: String::new(),
            target: target.to_string(),
            origin: String::new(),
            registers: Vec::new(),
            steps: Vec::new(),
            error: Some(message.into()),
        }
    }
}

/// A decoded instruction with its data-flow summary. Register and slot names
/// are canonical (see `canonical_reg`), so `w0` and `x0` are one value.
#[derive(Debug, Clone)]
pub struct Decoded {
    pub address: u64,
    pub mnem: String,
    pub text: String,
    pub reads: BTreeSet<String>,
    pub writes: BTreeSet<String>,
    pub mem_reads: BTreeSet<String>,
    pub mem_writes: BTreeSet<String>,
    pub imm: Option<u64>,
    pub branch_target: Option<u64>,
}

impl Decoded {
    fn is_call(&self) -> bool {
        matches!(
            self.mnem.as_str(),
            "bl" | "blr" | "blx" | "blraa" | "blraaz" | "call" | "callq" | "lcall"
        )
    }

    fn is_ret(&self) -> bool {
        match self.mnem.as_str() {
            "ret" | "retf" | "iretq" | "iretd" | "retaa" | "retab" | "bx" => true,
            // ARM's `pop {..., pc}` returns; x86's `pop rbp` does not.
            "pop" => self.text.contains("pc"),
            _ => false,
        }
    }

    fn is_conditional_branch(&self) -> bool {
        let m = self.mnem.as_str();
        m.starts_with("b.")
            || m == "cbz"
            || m == "cbnz"
            || m == "tbz"
            || m == "tbnz"
            || m == "cbz.w"
            || m == "cbnz.w"
            // x86: `jmp` is the unconditional form, every other `j*` is a
            // condition; `loop` decrements and branches.
            || (m.starts_with('j') && m != "jmp")
            || m == "loop"
            // ARM's `beq`, `bne.w`, ...
            || (crate::disasm::is_jump(m)
                && !matches!(m.trim_end_matches(".w"), "b" | "br" | "bx" | "bxj" | "tbb" | "tbh")
                && !m.starts_with("bra")
                && m != "jmp")
    }

    fn is_load(&self) -> bool {
        let m = self.mnem.as_str();
        m.starts_with("ldr")
            || m.starts_with("ldur")
            || m.starts_with("ldp")
            || m.starts_with("ldnp")
            || m.starts_with("ldar")
            || m.starts_with("ldxr")
            || m.starts_with("ldaxr")
            || m.starts_with("ld1")
            || m.starts_with("ld2")
            || m.starts_with("ld3")
            || m.starts_with("ld4")
            // x86 has no `ldr`: a memory operand that is a source is a load.
            || (!self.mem_reads.is_empty() && self.mem_writes.is_empty())
    }

    fn is_store(&self) -> bool {
        let m = self.mnem.as_str();
        m.starts_with("str")
            || m.starts_with("stur")
            || m.starts_with("stp")
            || m.starts_with("stnp")
            || m.starts_with("stlr")
            || m.starts_with("stxr")
            || m.starts_with("st1")
            || m.starts_with("st2")
            || m.starts_with("st3")
            || m.starts_with("st4")
            || m.starts_with("stm")
            || m == "push"
            || (!self.mem_writes.is_empty() && self.mem_reads.is_empty())
    }

    fn is_copy(&self) -> bool {
        let is_move = match self.mnem.as_str() {
            "mov" | "movz" | "movn" | "orr" | "orr.w" => true,
            // Thumb-1 `movs Rd, Rm` (encoding `0x0000`..`0x00ff`) is the
            // flag-setting register move; its immediate form (`movs r4, #1`)
            // is not a copy of a tracked register.
            "movs" => self.imm.is_none(),
            _ => false,
        };
        is_move
            && self.reads.len() <= 1
            && self.writes.len() == 1
            && self.mem_reads.is_empty()
            && self.mem_writes.is_empty()
    }

    fn is_immediate_only(&self) -> bool {
        self.imm.is_some() && self.reads.is_empty() && self.mem_reads.is_empty()
    }
}

/// Canonical register name for the value model: AArch64 half registers fold
/// into their parent (`w3` -> `x3`), x86 widths into their widest form
/// (`edi`/`di`/`dil` -> `rdi`, `r8d` -> `r8`), and `sp`/`x29`/`x30` keep their
/// own names, so a `str w0` and a later `ldr x2` hit the same value.
pub fn canonical_reg(name: &str, e_machine: u32) -> Option<String> {
    let n = name.trim().to_ascii_lowercase();
    if n.is_empty() {
        return None;
    }
    match e_machine {
        AARCH64 => aarch64_reg(&n),
        ARM32 => arm_reg(&n),
        X86_64 => x86_64_reg(&n),
        X86 => x86_reg(&n),
        _ => None,
    }
}

fn aarch64_reg(n: &str) -> Option<String> {
    match n {
        "sp" | "wsp" => return Some("sp".to_string()),
        "fp" => return Some("x29".to_string()),
        "lr" => return Some("x30".to_string()),
        "xzr" | "wzr" => return None,
        _ => {}
    }
    let (prefix, digits) = n.split_at(1);
    if !(prefix == "x" || prefix == "w") || digits.is_empty() || digits.len() > 2 {
        return None;
    }
    let index: u32 = digits.parse().ok()?;
    if index > 30 {
        return None;
    }
    Some(format!("x{index}"))
}

fn arm_reg(n: &str) -> Option<String> {
    match n {
        "sp" | "r13" => return Some("sp".to_string()),
        "lr" | "r14" => return Some("lr".to_string()),
        "pc" | "r15" => return Some("pc".to_string()),
        "fp" => return Some("r11".to_string()),
        "ip" => return Some("r12".to_string()),
        "sl" => return Some("r10".to_string()),
        "sb" => return Some("r9".to_string()),
        _ => {}
    }
    let digits = n.strip_prefix('r')?;
    let index: u32 = digits.parse().ok()?;
    if index > 15 {
        return None;
    }
    Some(format!("r{index}"))
}

/// x86-64: every width of a register is one value. The instruction pointer is
/// not a value register here (`lea`/RIP operands resolve to an address).
fn x86_64_reg(n: &str) -> Option<String> {
    if let Some(rest) = n.strip_prefix('r') {
        let digits = rest.trim_end_matches(['d', 'w', 'b']);
        if !digits.is_empty() && digits.len() <= 2 {
            if let Ok(index) = digits.parse::<u32>() {
                if (8..=15).contains(&index) {
                    return Some(format!("r{index}"));
                }
            }
        }
    }
    let canon = match n {
        "rax" | "eax" | "ax" | "al" | "ah" => "rax",
        "rbx" | "ebx" | "bx" | "bl" | "bh" => "rbx",
        "rcx" | "ecx" | "cx" | "cl" | "ch" => "rcx",
        "rdx" | "edx" | "dx" | "dl" | "dh" => "rdx",
        "rsi" | "esi" | "si" | "sil" => "rsi",
        "rdi" | "edi" | "di" | "dil" => "rdi",
        "rbp" | "ebp" | "bp" | "bpl" => "rbp",
        "rsp" | "esp" | "sp" | "spl" => "rsp",
        _ => return None,
    };
    Some(canon.to_string())
}

/// 32-bit x86: the `e`-registers and their 16/8-bit views fold together.
fn x86_reg(n: &str) -> Option<String> {
    let canon = match n {
        "eax" | "ax" | "al" | "ah" => "eax",
        "ebx" | "bx" | "bl" | "bh" => "ebx",
        "ecx" | "cx" | "cl" | "ch" => "ecx",
        "edx" | "dx" | "dl" | "dh" => "edx",
        "esi" | "si" | "sil" => "esi",
        "edi" | "di" | "dil" => "edi",
        "ebp" | "bp" | "bpl" => "ebp",
        "esp" | "sp" | "spl" => "esp",
        _ => return None,
    };
    Some(canon.to_string())
}

/// Stable key for a stack or global slot, e.g. `[sp+0x10]`, `[x29-0x8]`.
pub fn slot_key(base: &str, disp: i64) -> String {
    if disp > 0 {
        format!("[{base}+0x{disp:x}]")
    } else if disp < 0 {
        format!("[{base}-0x{:x}]", -disp)
    } else {
        format!("[{base}]")
    }
}

/// Parse what the user typed (`x0`, `w0`, `[sp, #0x10]`, `edi`, `[rbp-0x8]`)
/// into a canonical register name or slot key.
pub fn canonical_target(target: &str, e_machine: u32) -> Option<String> {
    let t = target.trim().to_ascii_lowercase().replace(' ', "");
    if t.is_empty() {
        return None;
    }
    if let Some(inner) = t.strip_prefix('[') {
        let inner = inner.strip_suffix(']')?;
        // Both spellings appear: `[rbp, #-0x8]` (what the dialog suggests) and
        // the compact `[rbp-0x8]` (the exact form of the decoded notes).
        let (base, raw_disp) = match inner.split_once(',') {
            Some((base, raw)) => (base, Some(raw)),
            None => match inner.rfind(['+', '-']) {
                Some(cut) if cut > 0 => (&inner[..cut], Some(&inner[cut..])),
                _ => (inner, None),
            },
        };
        let disp = match raw_disp {
            Some(raw) => {
                let raw = raw.trim_start_matches('#');
                let (negative, digits) = match raw.strip_prefix('-') {
                    Some(d) => (true, d),
                    None => (false, raw.strip_prefix('+').unwrap_or(raw)),
                };
                let value = if let Some(hex) = digits.strip_prefix("0x") {
                    i64::from_str_radix(hex, 16).ok()?
                } else {
                    digits.parse::<i64>().ok()?
                };
                if negative {
                    -value
                } else {
                    value
                }
            }
            None => 0,
        };
        let base = canonical_reg(base, e_machine)?;
        return Some(slot_key(&base, disp));
    }
    canonical_reg(&t, e_machine)
}

fn arg_registers(e_machine: u32) -> &'static [&'static str] {
    match e_machine {
        AARCH64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        ARM32 => &["r0", "r1", "r2", "r3"],
        // System V AMD64 (the Android x86-64 ABI).
        X86_64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        // 32-bit x86 passes arguments on the stack.
        X86 => &[],
        _ => &[],
    }
}

fn return_register(e_machine: u32) -> &'static str {
    match e_machine {
        ARM32 => "r0",
        X86_64 => "rax",
        X86 => "eax",
        _ => "x0",
    }
}

fn arg_index(reg: &str, e_machine: u32) -> Option<usize> {
    arg_registers(e_machine).iter().position(|r| *r == reg)
}

/// The register an indirect call jumps through (`blr x8`, `blx r3`,
/// `call rax`). A direct call encodes its target instead, and a memory-indirect
/// call (`call [rsp+0x8]`) has no register target.
fn indirect_call_target(ins: &Decoded, e_machine: u32) -> Option<String> {
    if !ins.is_call() || ins.branch_target.is_some() {
        return None;
    }
    let pointers: &[&str] = match e_machine {
        AARCH64 | ARM32 => &["pc", "lr", "sp"],
        _ => &["rsp", "esp", "rbp", "ebp", "rip", "eip"],
    };
    ins.reads
        .iter()
        .find(|reg| !pointers.contains(&reg.as_str()))
        .cloned()
}

fn base_of(slot: &str) -> Option<&str> {
    let inner = slot.strip_prefix('[')?.strip_suffix(']')?;
    let cut = inner.find(['+', '-']).unwrap_or(inner.len());
    Some(&inner[..cut])
}

fn slot_disp(slot: &str) -> i64 {
    let Some(inner) = slot.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return 0;
    };
    let rest = inner.trim_start_matches(|c: char| c != '+' && c != '-');
    let (negative, digits) = match rest.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, rest.strip_prefix('+').unwrap_or(rest)),
    };
    if digits.is_empty() {
        return 0;
    }
    let value = i64::from_str_radix(digits.trim_start_matches("0x"), 16).unwrap_or(0);
    if negative {
        -value
    } else {
        value
    }
}

fn role_rank(role: &str) -> u8 {
    match role {
        "origin" => 0,
        "modify" => 1,
        "use" => 2,
        "call_arg" => 3,
        _ => 4,
    }
}

/// Walk the definition chain backwards from `at` to the value's origin.
///
/// Registers and stack slots are followed the same way: a register is defined
/// by the instruction that writes it, a slot by the store that last wrote it.
/// The note of the deepest definition becomes the origin.
fn trace_backward(
    insns: &[Decoded],
    at: usize,
    target: &str,
    e_machine: u32,
) -> (String, Vec<TraceStep>) {
    const MAX_STEPS: usize = 80;
    let mut steps: Vec<TraceStep> = Vec::new();
    let mut want: BTreeSet<String> = BTreeSet::new();
    want.insert(target.to_string());

    let mut index = at.min(insns.len());
    // Selecting the instruction that writes the value makes that instruction
    // its definition, so the walk has to start just past it.
    if index < insns.len()
        && insns[index].writes.contains(target)
        && !insns[index].reads.contains(target)
    {
        index += 1;
    }
    while index > 0 && steps.len() < MAX_STEPS && !want.is_empty() {
        index -= 1;
        let ins = &insns[index];

        let reg_defs: Vec<String> = ins
            .writes
            .iter()
            .filter(|w| want.contains(*w))
            .cloned()
            .collect();
        let slot_defs: Vec<String> = ins
            .mem_writes
            .iter()
            .filter(|s| want.contains(*s))
            .cloned()
            .collect();

        for written in reg_defs {
            want.remove(&written);
            let (note, follow) = classify_def(insns, index, ins, &written, e_machine);
            steps.push(TraceStep {
                address: ins.address,
                role: "modify".to_string(),
                instruction: ins.text.clone(),
                note,
            });
            want.extend(follow);
        }

        for slot in slot_defs {
            want.remove(&slot);
            // A store defines the slot from the value it stores.
            steps.push(TraceStep {
                address: ins.address,
                role: "modify".to_string(),
                instruction: ins.text.clone(),
                note: format!("stored into {slot}"),
            });
            want.extend(ins.reads.iter().cloned());
        }
    }

    let mut origin = String::new();
    if let Some(last) = steps.last_mut() {
        last.role = "origin".to_string();
        origin = last.note.clone();
    }

    // The chain can end on an argument register that nothing in the function
    // wrote; that register is the function's incoming argument.
    let from_args: Option<(String, usize)> = want
        .iter()
        .find_map(|reg| arg_index(reg, e_machine).map(|i| (reg.clone(), i)));
    if let Some((reg, i)) = from_args {
        origin = format!("function argument arg{i} ({reg})");
    } else if origin.is_empty() {
        origin = if target.starts_with('[') {
            format!("no store to {target} before this point")
        } else {
            format!("{target} read before it is written")
        };
    }

    (origin, steps)
}

/// What kind of value a definition produces, and which registers to keep
/// following when it merely reshapes an earlier value.
fn classify_def(
    insns: &[Decoded],
    index: usize,
    ins: &Decoded,
    written: &str,
    e_machine: u32,
) -> (String, BTreeSet<String>) {
    let mut follow: BTreeSet<String> = BTreeSet::new();

    // A call writes its return value into x0/r0; the arguments it read are not
    // the value's origin, so nothing is followed there.
    if ins.is_call() && written == return_register(e_machine) {
        let callee = ins
            .branch_target
            .map(|a| format!("call to 0x{a:x}"))
            .unwrap_or_else(|| "indirect call".to_string());
        return (format!("return value of {callee}"), follow);
    }

    if ins.mnem == "adrp" {
        if let Some(page) = ins.imm {
            return (format!("page address 0x{page:x}"), follow);
        }
    }

    // `adrp x8, page` + `add x8, x8, #off`, or `add x8, x20, #off` where x20
    // already holds a page: the value is a real address, not a page.
    if ins.mnem == "add" || ins.mnem == "sub" {
        if let (Some(base), Some(offset)) = (ins.reads.iter().next(), ins.imm) {
            if let Some(page) = resolve_address(insns, index, base, 0) {
                let address = if ins.mnem == "add" {
                    page.wrapping_add(offset)
                } else {
                    page.wrapping_sub(offset)
                };
                return (format!("address 0x{address:x} ({written})"), follow);
            }
        }
    }

    // `lea rax, [rip+off]` / `lea rax, [0x...]` computes an address and never
    // touches memory, so the resolved address is the value.
    if ins.mnem == "lea" {
        if let Some(address) = ins.imm {
            return (format!("address 0x{address:x} ({written})"), follow);
        }
    }

    if ins.is_load() {
        if let Some(slot) = ins.mem_reads.iter().next() {
            if let Some(base) = base_of(slot) {
                if let Some(address) = resolve_address(insns, index, base, 0) {
                    let address = address.wrapping_add_signed(slot_disp(slot));
                    return (
                        format!("memory load from 0x{address:x} into {written}"),
                        follow,
                    );
                }
                // A stack slot: keep walking to the store that filled it.
                if STACK_BASES.contains(&base) {
                    follow.insert(slot.clone());
                }
            }
            return (format!("memory load from {slot} into {written}"), follow);
        }
    }

    // `xor eax, eax` is the x86 zero idiom, not a read of the old value.
    if ins.mnem == "xor"
        && ins.reads.len() == 1
        && ins.writes.len() == 1
        && ins.reads.iter().eq(ins.writes.iter())
    {
        return (format!("immediate 0x0 into {written}"), follow);
    }

    if ins.is_immediate_only() {
        return (
            format!("immediate 0x{:x} into {written}", ins.imm.unwrap_or(0)),
            follow,
        );
    }

    if ins.is_copy() {
        if let Some(source) = ins.reads.iter().next() {
            follow.insert(source.clone());
            return (format!("copy of {source}"), follow);
        }
    }

    if ins.reads.len() == 1 {
        if let Some(source) = ins.reads.iter().next() {
            let op = if ins.imm.is_some() {
                format!("{} {}+imm", ins.mnem, source)
            } else {
                format!("{} of {source}", ins.mnem)
            };
            follow.insert(source.clone());
            return (format!("{op} into {written}"), follow);
        }
    }

    (format!("{} into {written}", ins.mnem), follow)
}

/// Resolve a register that holds an address: `adrp`, `adrp`+`add`/`sub`, or a
/// `mov`/`orr` of such a register. The look-back is short on purpose; a value
/// carried further than a few instructions is not this definition's origin.
fn resolve_address(insns: &[Decoded], index: usize, reg: &str, depth: usize) -> Option<u64> {
    if depth > 4 {
        return None;
    }
    for i in (0..index).rev().take(4) {
        let ins = &insns[i];
        if !ins.writes.contains(reg) {
            continue;
        }
        match ins.mnem.as_str() {
            "adrp" => return ins.imm,
            "add" | "sub" => {
                let base = ins.reads.iter().next()?;
                let page = resolve_address(insns, i, base, depth + 1)?;
                let offset = ins.imm.unwrap_or(0);
                return Some(if ins.mnem == "add" {
                    page.wrapping_add(offset)
                } else {
                    page.wrapping_sub(offset)
                });
            }
            "mov" | "orr" if ins.reads.len() == 1 => {
                let base = ins.reads.iter().next()?;
                return resolve_address(insns, i, base, depth + 1);
            }
            _ => return None,
        }
    }
    None
}

/// Walk forward from `at` to every use of the value, stopping where it is
/// overwritten.
fn trace_forward(insns: &[Decoded], at: usize, target: &str, e_machine: u32) -> Vec<TraceStep> {
    let mut steps: Vec<TraceStep> = Vec::new();
    if at >= insns.len() {
        return steps;
    }
    let mut live: BTreeSet<String> = BTreeSet::new();
    live.insert(target.to_string());

    for (index, ins) in insns.iter().enumerate().skip(at) {
        if ins.is_ret() {
            // A return carries a value only in the ABI return register; a
            // callee-saved register (x19, rbx) still holding it is not what
            // the caller receives.
            let ret_reg = return_register(e_machine);
            if live.contains(ret_reg) {
                steps.push(TraceStep {
                    address: ins.address,
                    role: "return".to_string(),
                    instruction: ins.text.clone(),
                    note: format!("returned in {ret_reg}"),
                });
            }
            break;
        }

        if ins.is_call() {
            // The call reads its target and its argument registers; the return
            // value is a new value. A register target (`blr x8`) is a use even
            // when the call is the selected instruction, because the call
            // consumes it. Register arguments are only reported past the
            // selection point (`index > at`): on the call itself a value in the
            // return register is the callee's result, not an argument.
            let target = indirect_call_target(ins, e_machine);
            if let Some(reg) = target.as_deref() {
                if live.contains(reg) {
                    steps.push(TraceStep {
                        address: ins.address,
                        role: "call_arg".to_string(),
                        instruction: ins.text.clone(),
                        note: format!("indirect call target ({reg})"),
                    });
                }
            }
            if index > at {
                let callee = ins
                    .branch_target
                    .map(|a| format!("call to 0x{a:x}"))
                    .unwrap_or_else(|| "indirect call".to_string());
                // AArch64/ARM32/x86-64 pass arguments in registers; the value
                // is passed when it is live in one of them. 32-bit x86 uses
                // the stack, so it has no argument registers to report.
                for (position, reg) in arg_registers(e_machine).iter().enumerate() {
                    if target.as_deref() == Some(*reg) || !live.contains(*reg) {
                        continue;
                    }
                    steps.push(TraceStep {
                        address: ins.address,
                        role: "call_arg".to_string(),
                        instruction: ins.text.clone(),
                        note: format!("passed as arg{position} ({reg}) to {callee}"),
                    });
                }
                for reg in arg_registers(e_machine) {
                    live.remove(*reg);
                }
                live.remove(return_register(e_machine));
                if live.is_empty() {
                    break;
                }
            }
            continue;
        }

        let used_as_read = live.iter().any(|v| ins.reads.contains(v));
        let used_as_base = live.iter().any(|v| ins.mem_reads.contains(v));
        // Tracing a slot itself: the load reads the slot's value, so it is not
        // merely the base of the access.
        let loaded_slot = live
            .iter()
            .find(|v| v.starts_with('[') && ins.mem_reads.contains(*v))
            .cloned();
        if used_as_read || used_as_base {
            let note = if ins.is_conditional_branch() {
                "branch condition".to_string()
            } else if let Some(slot) = loaded_slot {
                format!("loaded from {slot}")
            } else if used_as_base && !used_as_read {
                "base address of a memory access".to_string()
            } else if ins.is_store() {
                ins.mem_writes
                    .iter()
                    .next()
                    .map(|s| format!("stored to {s}"))
                    .unwrap_or_else(|| format!("used by {}", ins.mnem))
            } else {
                format!("used by {}", ins.mnem)
            };
            steps.push(TraceStep {
                address: ins.address,
                role: "use".to_string(),
                instruction: ins.text.clone(),
                note,
            });
        }

        // The instruction at `at` produces the value; it does not end it.
        // Anywhere else a write that does not read the register replaces the
        // value, so the old value stops here (`mov x0, sp`, `ldr x0, [x1]`,
        // `mov rax, 0`). A read-modify-write (`add x0, x0, #1`) is not a kill.
        if index > at {
            for written in ins.writes.iter() {
                if !ins.reads.contains(written) {
                    live.remove(written);
                }
            }
        }

        // A copy keeps the value in the source and puts a copy of it in the
        // destination, so both registers carry the value afterwards
        // (`mov x19, x0` aliases x19). A store writes memory, not a register.
        if ins.is_copy() && ins.reads.iter().any(|r| live.contains(r)) {
            for dest in ins.writes.iter() {
                if !ins.reads.contains(dest) {
                    live.insert(dest.clone());
                }
            }
        }

        if index > at && live.is_empty() {
            break;
        }
    }

    steps
}

/// Decode one function's bytes into the data-flow model.
pub fn decode(
    bytes: &[u8],
    address: u64,
    e_machine: u32,
    thumb: bool,
) -> Result<Vec<Decoded>, String> {
    let mut cs = match e_machine {
        AARCH64 => Capstone::new()
            .arm64()
            .mode(arch::arm64::ArchMode::Arm)
            .build()
            .map_err(|e| format!("Failed to create ARM64 Capstone: {e}"))?,
        ARM32 => {
            let mode = if thumb {
                arch::arm::ArchMode::Thumb
            } else {
                arch::arm::ArchMode::Arm
            };
            Capstone::new()
                .arm()
                .mode(mode)
                .extra_mode([arch::arm::ArchExtraMode::V8].iter().copied())
                .build()
                .map_err(|e| format!("Failed to create ARM Capstone: {e}"))?
        }
        X86_64 => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode64)
            .build()
            .map_err(|e| format!("Failed to create X86_64 Capstone: {e}"))?,
        X86 => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode32)
            .build()
            .map_err(|e| format!("Failed to create X86 Capstone: {e}"))?,
        other => {
            return Err(format!(
                "Trace Value supports AArch64, ARM32, x86-64 and x86 only; this file is {} (e_machine {other})",
                crate::elf_parser::arch_name(other)
            ))
        }
    };
    cs.set_detail(true)
        .map_err(|e| format!("Failed to enable Capstone detail: {e}"))?;

    let insns = cs
        .disasm_all(bytes, address)
        .map_err(|e| format!("Disassembly error: {e}"))?;

    let mut out = Vec::with_capacity(insns.len());
    for insn in insns.iter() {
        let mnem = insn.mnemonic().unwrap_or("").to_ascii_lowercase();
        let text = format!(
            "{} {}",
            insn.mnemonic().unwrap_or(""),
            insn.op_str().unwrap_or("")
        )
        .trim()
        .to_string();
        let mut decoded = Decoded {
            address: insn.address(),
            mnem,
            text,
            reads: BTreeSet::new(),
            writes: BTreeSet::new(),
            mem_reads: BTreeSet::new(),
            mem_writes: BTreeSet::new(),
            imm: None,
            branch_target: crate::disasm::detail_branch_target(&cs, insn),
        };

        if let Ok(detail) = cs.insn_detail(insn) {
            for reg in detail.regs_read() {
                if let Some(name) = cs.reg_name(*reg) {
                    if let Some(canon) = canonical_reg(&name, e_machine) {
                        decoded.reads.insert(canon);
                    }
                }
            }
            for reg in detail.regs_write() {
                if let Some(name) = cs.reg_name(*reg) {
                    if let Some(canon) = canonical_reg(&name, e_machine) {
                        decoded.writes.insert(canon);
                    }
                }
            }
            decode_operands(
                &cs,
                &detail,
                e_machine,
                insn.address() + insn.bytes().len() as u64,
                &mut decoded,
            );
        }

        out.push(decoded);
    }
    Ok(out)
}

fn decode_operands(
    cs: &Capstone,
    detail: &InsnDetail,
    e_machine: u32,
    insn_end: u64,
    decoded: &mut Decoded,
) {
    // A store writes memory, a load reads it. Capstone lists the operands in
    // assembly order, which differs between the store and load forms.
    let memory_is_write = decoded.is_store() && !decoded.is_load();

    match e_machine {
        AARCH64 => {
            if let Some(arch) = detail.arch_detail().arm64() {
                for (index, op) in arch.operands().enumerate() {
                    match op.op_type {
                        Arm64OperandType::Imm(value) => decoded.imm = Some(value as u64),
                        Arm64OperandType::Mem(mem) => {
                            let base = cs
                                .reg_name(mem.base())
                                .and_then(|n| canonical_reg(&n, e_machine));
                            if let Some(base) = base {
                                let key = slot_key(&base, mem.disp() as i64);
                                if memory_is_write || index == 0 {
                                    decoded.mem_writes.insert(key);
                                } else {
                                    decoded.mem_reads.insert(key);
                                }
                            }
                        }
                        Arm64OperandType::Reg(reg) => {
                            if index == 0
                                && decoded.writes.is_empty()
                                && !decoded.is_load()
                                && !decoded.is_store()
                            {
                                if let Some(name) = cs.reg_name(reg) {
                                    if let Some(canon) = canonical_reg(&name, e_machine) {
                                        decoded.writes.insert(canon);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        ARM32 => {
            if let Some(arch) = detail.arch_detail().arm() {
                for (index, op) in arch.operands().enumerate() {
                    match op.op_type {
                        ArmOperandType::Imm(value) => decoded.imm = Some(value as u64),
                        ArmOperandType::Mem(mem) => {
                            let base = cs
                                .reg_name(mem.base())
                                .and_then(|n| canonical_reg(&n, e_machine));
                            if let Some(base) = base {
                                let key = slot_key(&base, mem.disp() as i64);
                                if memory_is_write || index == 0 {
                                    decoded.mem_writes.insert(key);
                                } else {
                                    decoded.mem_reads.insert(key);
                                }
                            }
                        }
                        ArmOperandType::Reg(reg) => {
                            if index == 0
                                && decoded.writes.is_empty()
                                && !decoded.is_load()
                                && !decoded.is_store()
                            {
                                if let Some(name) = cs.reg_name(reg) {
                                    if let Some(canon) = canonical_reg(&name, e_machine) {
                                        decoded.writes.insert(canon);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        X86_64 | X86 => {
            if let Some(arch) = detail.arch_detail().x86() {
                for (index, op) in arch.operands().enumerate() {
                    match op.op_type {
                        X86OperandType::Imm(value) => decoded.imm = Some(value as u64),
                        X86OperandType::Mem(mem) => {
                            let (slot, regs) = x86_mem(cs, &mem, insn_end, e_machine);
                            decoded.reads.extend(regs);
                            // `lea` computes an address and reads no memory.
                            if decoded.mnem == "lea" {
                                if let Some(address) = x86_effective_address(cs, &mem, insn_end) {
                                    decoded.imm = Some(address);
                                }
                                continue;
                            }
                            if let Some(slot) = slot {
                                // Intel syntax: a memory operand in position 0
                                // is the destination (a store).
                                if index == 0 {
                                    decoded.mem_writes.insert(slot);
                                } else {
                                    decoded.mem_reads.insert(slot);
                                }
                            }
                        }
                        X86OperandType::Reg(reg) if index == 0 && decoded.writes.is_empty() => {
                            if let Some(name) = cs.reg_name(reg) {
                                if let Some(canon) = canonical_reg(&name, e_machine) {
                                    decoded.writes.insert(canon);
                                }
                            }
                        }
                        X86OperandType::Reg(_) => {}
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }
}

/// Slot key for an x86 memory operand, plus the registers it reads. A
/// RIP-relative operand resolves to its absolute address (`[0x...]`), as does
/// a plain absolute displacement; `[rsp+0x10]` / `[rbp-0x8]` keep their base.
fn x86_mem(
    cs: &Capstone,
    mem: &capstone::arch::x86::X86OpMem,
    insn_end: u64,
    e_machine: u32,
) -> (Option<String>, BTreeSet<String>) {
    let mut regs = BTreeSet::new();
    let base_id = mem.base();
    let mut base_name = None;
    for id in [base_id, mem.index()] {
        if let Some(name) = cs.reg_name(id) {
            if id == base_id {
                base_name = Some(name.clone());
            }
            // A RIP base is a position, not a value to follow.
            if let Some(canon) = canonical_reg(&name, e_machine) {
                regs.insert(canon);
            }
        }
    }
    let disp = mem.disp();
    let index = cs
        .reg_name(mem.index())
        .filter(|name| !name.is_empty())
        .and_then(|name| canonical_reg(&name, e_machine));
    let slot = match base_name.as_deref() {
        Some("rip") | Some("eip") => {
            let target = insn_end.wrapping_add_signed(disp);
            Some(slot_key(&format!("0x{target:x}"), 0))
        }
        _ => {
            // An indexed access keeps the index in the key, so `[rbp+rax*8]`
            // and `[rbp+rdx*8]` are not the same slot.
            let key_base = match (
                base_name
                    .as_deref()
                    .and_then(|n| canonical_reg(n, e_machine)),
                index,
            ) {
                (Some(base), Some(index)) => Some(format!("{base}+{index}*{}", mem.scale())),
                (Some(base), None) => Some(base),
                (None, Some(index)) => Some(format!("{index}*{}", mem.scale())),
                (None, None) => None,
            };
            match key_base {
                Some(base) => Some(slot_key(&base, disp)),
                None if disp != 0 => Some(slot_key(&format!("0x{:x}", disp as u64), 0)),
                None => None,
            }
        }
    };
    (slot, regs)
}

/// Absolute address computed by `lea` when it has no register base.
fn x86_effective_address(
    cs: &Capstone,
    mem: &capstone::arch::x86::X86OpMem,
    insn_end: u64,
) -> Option<u64> {
    let disp = mem.disp();
    match cs.reg_name(mem.base()).as_deref() {
        Some("rip") | Some("eip") => Some(insn_end.wrapping_add_signed(disp)),
        Some(_) => None,
        None => Some(disp as u64),
    }
}

/// Trace one register or stack slot inside the function that contains
/// `address`.
pub fn trace_value(ctx: &ElfContext, address: u64, target: &str) -> TraceValueReport {
    let info = match ctx.get_info() {
        Ok(info) => info,
        Err(err) => return TraceValueReport::failed(0, target, format!("Invalid ELF: {err}")),
    };
    let e_machine = info.e_machine;
    if !matches!(e_machine, AARCH64 | ARM32 | X86_64 | X86) {
        return TraceValueReport::failed(
            0,
            target,
            format!(
                "Trace Value supports AArch64, ARM32, x86-64 and x86 only; this file is {} (e_machine {e_machine})",
                crate::elf_parser::arch_name(e_machine)
            ),
        );
    }

    let range = crate::decompiler::find_function_range(ctx, address);
    if range.size == 0 {
        let what = if range.name.is_empty() {
            "the function".to_string()
        } else {
            range.name.clone()
        };
        return TraceValueReport::failed(
            range.start,
            target,
            format!("No body found for {what} at 0x{address:x}"),
        );
    }

    let offset = match ctx.vaddr_to_offset(range.start) {
        Some(offset) => offset as usize,
        None => {
            return TraceValueReport::failed(
                range.start,
                target,
                format!("0x{:x} is not inside a mapped segment", range.start),
            )
        }
    };
    let max_bytes = (range.size as usize).min(ctx.raw.len().saturating_sub(offset));
    let slice = &ctx.raw[offset..offset + max_bytes];

    let insns = match decode(slice, range.start, e_machine, range.thumb) {
        Ok(insns) if !insns.is_empty() => insns,
        Ok(_) => {
            return TraceValueReport::failed(
                range.start,
                target,
                "No instructions decoded for the function".to_string(),
            )
        }
        Err(err) => return TraceValueReport::failed(range.start, target, err),
    };

    let registers = function_registers(&insns);

    // Validate the target only now: an unknown register still returns the
    // function's register chips, so the UI can offer a valid one.
    let canonical = match canonical_target(target, e_machine) {
        Some(c) => c,
        None => {
            let mut report = TraceValueReport::failed(
                range.start,
                target,
                format!(
                    "'{target}' is not a register or stack slot on {}",
                    crate::elf_parser::arch_name(e_machine)
                ),
            );
            report.function_name = range.name.clone();
            report.registers = registers;
            return report;
        }
    };

    // The instruction the user selected: the one at `address`, or the nearest
    // one below it.
    let at = match insns.iter().position(|i| i.address >= address) {
        Some(i) if insns[i].address == address => i,
        Some(i) => i.saturating_sub(1),
        None => insns.len() - 1,
    };

    let (origin, mut steps) = trace_backward(&insns, at, &canonical, e_machine);
    steps.extend(trace_forward(&insns, at, &canonical, e_machine));
    steps.sort_by_key(|s| (s.address, role_rank(&s.role)));
    steps.dedup_by(|a, b| a.address == b.address && a.role == b.role);

    TraceValueReport {
        function_address: range.start,
        function_name: range.name,
        target: canonical,
        origin,
        registers,
        steps,
        error: None,
    }
}

/// The function's registers in display order, without the pointers the UI does
/// not offer as chips. An error report carries this too, so the Trace dialog can
/// always show a tappable chip.
fn function_registers(insns: &[Decoded]) -> Vec<String> {
    let mut registers: Vec<String> = insns
        .iter()
        .flat_map(|i| i.writes.iter().chain(i.reads.iter()).cloned())
        .filter(|r| {
            !r.starts_with('[')
                && !matches!(
                    r.as_str(),
                    "pc" | "lr" | "sp" | "rsp" | "rbp" | "esp" | "ebp"
                )
        })
        .collect::<BTreeSet<String>>()
        .into_iter()
        .collect();
    registers.sort_by_key(|r| reg_sort_key(r));
    registers.truncate(24);
    registers
}

fn reg_sort_key(reg: &str) -> (u8, u32) {
    if let Some(digits) = reg.strip_prefix('x') {
        return (0, digits.parse::<u32>().unwrap_or(99));
    }
    if let Some(digits) = reg.strip_prefix('r') {
        if let Ok(index) = digits.parse::<u32>() {
            return (1, index);
        }
    }
    const X86_64_ORDER: [&str; 16] = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    if let Some(index) = X86_64_ORDER.iter().position(|r| *r == reg) {
        return (2, index as u32);
    }
    const X86_ORDER: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
    if let Some(index) = X86_ORDER.iter().position(|r| *r == reg) {
        return (3, index as u32);
    }
    (4, 99)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(words: &[u32]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(words.len() * 4);
        for word in words {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    fn decode_aarch64(base: u64, words: &[u32]) -> Vec<Decoded> {
        decode(&encode(words), base, AARCH64, false).expect("decode")
    }

    fn decode_x86_64(base: u64, bytes: &[u8]) -> Vec<Decoded> {
        decode(bytes, base, X86_64, false).expect("decode")
    }

    #[test]
    fn jni_call_chain_origin_is_the_first_argument() {
        // mov x20, x0 ; ldr x8, [x20] ; blr x8 ; ret
        let insns = decode_aarch64(
            0x1000,
            &[0xAA00_03F4, 0xF940_0288, 0xD63F_0100, 0xD65F_03C0],
        );
        assert_eq!(insns.len(), 4);

        // x20 is a copy of x0, so its origin is arg0.
        let (origin, steps) = trace_backward(&insns, 1, "x20", AARCH64);
        assert_eq!(origin, "function argument arg0 (x0)");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].address, 0x1000);
        assert_eq!(steps[0].role, "origin");

        // Selecting the writing instruction itself still yields the same chain.
        let (origin, steps) = trace_backward(&insns, 0, "x20", AARCH64);
        assert_eq!(origin, "function argument arg0 (x0)");
        assert_eq!(steps[0].address, 0x1000);

        // x8 is loaded from the object x20 points at.
        let (origin, steps) = trace_backward(&insns, 2, "x8", AARCH64);
        assert!(origin.starts_with("memory load from [x20]"), "{origin}");
        assert_eq!(steps[0].address, 0x1004);

        // Forward, x8 is the target of the indirect JNI call.
        let steps = trace_forward(&insns, 2, "x8", AARCH64);
        assert_eq!(steps[0].address, 0x1008);
        assert_eq!(steps[0].role, "call_arg");
        assert!(steps[0].note.contains("indirect call"), "{}", steps[0].note);
    }

    #[test]
    fn adrp_and_add_resolve_to_the_real_address() {
        // adrp x20, #0xb000 (Capstone's adrp immediate is already the absolute
        // page, not the PC-relative delta) ; add x8, x20, #0x2a ; ldr x0, [x8]
        let insns = decode_aarch64(0x2000, &[0xB000_0054, 0x9100_AA88, 0xF940_0100]);
        let (origin, steps) = trace_backward(&insns, 2, "x8", AARCH64);
        assert_eq!(origin, "address 0xb02a (x8)");
        assert_eq!(steps[0].address, 0x2004);
        assert_eq!(steps[0].role, "origin");

        // The loaded value keeps the resolved address in its note.
        let (origin, _) = trace_backward(&insns, 3, "x0", AARCH64);
        assert_eq!(origin, "memory load from 0xb02a into x0");
    }

    #[test]
    fn half_register_writes_feed_their_full_register_and_stack_slots() {
        // mov w0, #1 ; str w0, [sp, #8] ; ldr x2, [sp, #8]
        let insns = decode_aarch64(0x3000, &[0x5280_0020, 0xB900_0BE0, 0xF940_07E2]);
        assert!(insns[0].writes.contains("x0"));
        assert!(insns[1].mem_writes.contains("[sp+0x8]"));
        assert!(insns[2].mem_reads.contains("[sp+0x8]"));

        let (origin, _) = trace_backward(&insns, 3, "x2", AARCH64);
        assert_eq!(origin, "immediate 0x1 into x0");

        let (origin, _) = trace_backward(&insns, 2, "[sp+0x8]", AARCH64);
        assert_eq!(origin, "immediate 0x1 into x0");
    }

    #[test]
    fn forward_walk_marks_branch_conditions_and_return() {
        // ldr x0, [x8] ; cbz x0, #8 ; mov x0, #1 ; ret
        let insns = decode_aarch64(
            0x4000,
            &[0xF940_0100, 0xB400_0040, 0xD280_0020, 0xD65F_03C0],
        );
        let steps = trace_forward(&insns, 0, "x0", AARCH64);
        assert_eq!(steps[0].address, 0x4004);
        assert_eq!(steps[0].note, "branch condition");
        // mov x0, #1 kills the loaded value, so the walk stops before `ret`.
        assert!(!steps.iter().any(|s| s.role == "return"));
    }

    #[test]
    fn arm32_follows_registers_and_stack_slots() {
        // mov r0, r1 ; str r0, [sp, #4] ; ldr r2, [sp, #4]
        let insns = decode(
            &encode(&[0xE1A0_0001, 0xE58D_0004, 0xE59D_2004]),
            0x5000,
            ARM32,
            false,
        )
        .expect("decode");
        assert_eq!(insns.len(), 3);
        assert!(insns[1].mem_writes.contains("[sp+0x4]"));

        let (origin, _) = trace_backward(&insns, 3, "r2", ARM32);
        assert_eq!(origin, "function argument arg1 (r1)");
    }

    #[test]
    fn overwriting_a_register_ends_its_forward_lifetime() {
        // mov x19, x0 ; mov x0, sp ; str x1, [sp, #8] ; add x2, x19, #1 ; ret
        let insns = decode_aarch64(
            0x6000,
            &[
                0xAA00_03F3, // mov x19, x0
                0x9100_03E0, // mov x0, sp
                0xF900_07E1, // str x1, [sp, #8]
                0x9100_0662, // add x2, x19, #1
                0xD65F_03C0, // ret
            ],
        );
        let steps = trace_forward(&insns, 0, "x0", AARCH64);

        // The reg-reg copy is the use, and it keeps the value in x19.
        assert_eq!(steps[0].address, 0x6000);
        assert_eq!(steps[0].role, "use");

        // `mov x0, sp` replaces x0; it does not read the old value, so it is
        // not a use, and `sp` is not followed under x0 (the `str` through sp
        // would otherwise look like a use).
        assert!(
            !steps.iter().any(|s| s.address == 0x6004),
            "mov x0, sp must not be a use: {steps:?}"
        );
        assert!(
            !steps.iter().any(|s| s.address == 0x6008),
            "sp must not be tracked under x0: {steps:?}"
        );

        // The alias still carries the value.
        let alias_use = steps.iter().find(|s| s.address == 0x600C).expect("x19 use");
        assert_eq!(alias_use.role, "use");

        // x19 is callee-saved, so this is not what the caller receives.
        assert!(
            !steps.iter().any(|s| s.role == "return"),
            "x19 is not a return value: {steps:?}"
        );
    }

    #[test]
    fn return_step_needs_the_abi_return_register() {
        // mov x19, x0 ; mov x0, #0 ; ret — only the callee-saved copy is left.
        let insns = decode_aarch64(0x6100, &[0xAA00_03F3, 0xD280_0000, 0xD65F_03C0]);
        let steps = trace_forward(&insns, 0, "x0", AARCH64);
        assert!(!steps.iter().any(|s| s.role == "return"), "{steps:?}");

        // mov x0, x1 ; ret
        let insns = decode_aarch64(0x6200, &[0xAA01_03E0, 0xD65F_03C0]);
        let steps = trace_forward(&insns, 0, "x1", AARCH64);
        let ret = steps
            .iter()
            .find(|s| s.role == "return")
            .expect("return step");
        assert_eq!(ret.note, "returned in x0");
    }

    #[test]
    fn x86_64_follows_registers_and_rip_relative_lea() {
        // mov rax, rdi ; mov [rbp-8], rax ; mov rbx, rax ; ret
        let insns = decode_x86_64(
            0x7000,
            &[
                0x48, 0x89, 0xF8, // mov rax, rdi
                0x48, 0x89, 0x45, 0xF8, // mov [rbp-8], rax
                0x48, 0x89, 0xC3, // mov rbx, rax
                0xC3, // ret
            ],
        );
        assert_eq!(insns.len(), 4);
        assert!(insns[1].mem_writes.contains("[rbp-0x8]"), "{:?}", insns[1]);
        assert!(insns[2].reads.contains("rax"));

        let (origin, _) = trace_backward(&insns, 0, "rax", X86_64);
        assert_eq!(origin, "function argument arg0 (rdi)");

        let steps = trace_forward(&insns, 0, "rax", X86_64);
        assert_eq!(steps[0].note, "stored to [rbp-0x8]");
        assert_eq!(steps[1].note, "used by mov");
        assert_eq!(steps.last().unwrap().role, "return");
        assert_eq!(steps.last().unwrap().note, "returned in rax");

        // lea rax, [rip+0x10] at 0x7100 (7 bytes) -> 0x7117
        let insns = decode_x86_64(0x7100, &[0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00]);
        assert_eq!(insns[0].imm, Some(0x7117));
        assert!(insns[0].mem_reads.is_empty());
        let (origin, _) = trace_backward(&insns, 0, "rax", X86_64);
        assert_eq!(origin, "address 0x7117 (rax)");
    }

    #[test]
    fn x86_64_and_x86_follow_stack_slots() {
        // mov [rbp-8], rsi ; mov rax, [rbp-8] ; ret
        let insns = decode_x86_64(
            0x7200,
            &[
                0x48, 0x89, 0x75, 0xF8, // mov [rbp-8], rsi
                0x48, 0x8B, 0x45, 0xF8, // mov rax, [rbp-8]
                0xC3, // ret
            ],
        );
        assert!(insns[0].mem_writes.contains("[rbp-0x8]"), "{:?}", insns[0]);
        assert!(insns[1].mem_reads.contains("[rbp-0x8]"), "{:?}", insns[1]);
        let (origin, _) = trace_backward(&insns, 1, "rax", X86_64);
        assert_eq!(origin, "function argument arg1 (rsi)");

        // Indexed accesses keep the index in the slot key.
        let insns = decode_x86_64(
            0x7400,
            &[
                0x48, 0x8B, 0x44, 0xC5, 0xF0, // mov rax, [rbp+rax*8-0x10]
                0x48, 0x8B, 0x44, 0xD5, 0xF0, // mov rax, [rbp+rdx*8-0x10]
            ],
        );
        assert!(
            insns[0].mem_reads.contains("[rbp+rax*8-0x10]"),
            "{:?}",
            insns[0]
        );
        assert!(
            insns[1].mem_reads.contains("[rbp+rdx*8-0x10]"),
            "{:?}",
            insns[1]
        );

        // 32-bit: mov eax, [esp+4] ; mov [ebp-4], eax ; mov edx, [ebp-4] ; ret
        let insns = decode(
            &[
                0x8B, 0x44, 0x24, 0x04, // mov eax, [esp+4]
                0x89, 0x45, 0xFC, // mov [ebp-4], eax
                0x8B, 0x55, 0xFC, // mov edx, [ebp-4]
                0xC3, // ret
            ],
            0x7300,
            X86,
            false,
        )
        .expect("decode");
        assert!(insns[0].writes.contains("eax"), "{:?}", insns[0]);
        assert!(insns[0].mem_reads.contains("[esp+0x4]"), "{:?}", insns[0]);

        let (origin, _) = trace_backward(&insns, 0, "eax", X86);
        assert_eq!(origin, "memory load from [esp+0x4] into eax");

        // The stack slot follows its store back to that load.
        let (origin, _) = trace_backward(&insns, 2, "[ebp-0x4]", X86);
        assert_eq!(origin, "memory load from [esp+0x4] into eax");
    }

    #[test]
    fn unknown_target_still_reports_the_register_chips() {
        let path = format!(
            "{}/test_fixtures/accuracy/libpowerampcore.so",
            env!("CARGO_MANIFEST_DIR")
        );
        if !std::path::Path::new(&path).exists() {
            // The fixture is gitignored; the accuracy suite skips the same way.
            return;
        }
        let ctx = crate::elf_parser::ElfContext::open(&path).expect("open fixture");
        let report = trace_value(&ctx, 0x2d7874, "notareg");
        assert!(report.error.is_some(), "{report:?}");
        assert_eq!(report.function_name, "internal_set_dspi");
        assert_eq!(report.function_address, 0x2d7874);
        assert!(!report.registers.is_empty(), "no chips: {report:?}");
    }

    #[test]
    fn unsupported_machines_get_one_clean_message() {
        // e_machine 8 is MIPS.
        let err = decode(&encode(&[0x9090_9090]), 0x1000, 8, false).unwrap_err();
        assert!(
            err.contains("supports AArch64, ARM32, x86-64 and x86 only"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn targets_are_canonicalised_from_what_the_user_types() {
        assert_eq!(canonical_target("W0", AARCH64).as_deref(), Some("x0"));
        assert_eq!(canonical_target("x29", AARCH64).as_deref(), Some("x29"));
        assert_eq!(
            canonical_target("[sp, #-0x8]", AARCH64).as_deref(),
            Some("[sp-0x8]")
        );
        assert_eq!(canonical_target("q0", AARCH64), None);
        assert_eq!(canonical_target("r0", ARM32).as_deref(), Some("r0"));
        assert_eq!(canonical_target("r13", ARM32).as_deref(), Some("sp"));

        // x86-64 widths fold into one value; the pointer registers stay named.
        assert_eq!(canonical_target("EAX", X86_64).as_deref(), Some("rax"));
        assert_eq!(canonical_target("edi", X86_64).as_deref(), Some("rdi"));
        assert_eq!(canonical_target("r8d", X86_64).as_deref(), Some("r8"));
        assert_eq!(canonical_target("ah", X86_64).as_deref(), Some("rax"));
        assert_eq!(canonical_target("rsp", X86_64).as_deref(), Some("rsp"));
        assert_eq!(
            canonical_target("[rbp, #-0x8]", X86_64).as_deref(),
            Some("[rbp-0x8]")
        );

        // 32-bit x86 keeps its `e` names.
        assert_eq!(canonical_target("EDI", X86).as_deref(), Some("edi"));
        assert_eq!(canonical_target("ax", X86).as_deref(), Some("eax"));
        assert_eq!(
            canonical_target("[esp, #4]", X86).as_deref(),
            Some("[esp+0x4]")
        );
    }

    #[test]
    fn direct_calls_report_abi_argument_registers() {
        // mov x1, x0 ; bl #0x1104 ; ret — the value is arg0 and arg1 at once.
        let insns = decode_aarch64(0x1000, &[0xAA00_03E1, 0x9400_0040, 0xD65F_03C0]);
        let steps = trace_forward(&insns, 0, "x0", AARCH64);
        assert_eq!(steps.len(), 3, "{steps:?}");
        assert_eq!(steps[0].role, "use");
        assert_eq!(steps[1].role, "call_arg");
        assert_eq!(steps[1].address, 0x1004);
        assert_eq!(steps[1].note, "passed as arg0 (x0) to call to 0x1104");
        assert_eq!(steps[2].note, "passed as arg1 (x1) to call to 0x1104");

        // mov rsi, rdi ; call rel32 — System V arg0 and arg1.
        let insns = decode_x86_64(
            0x5000,
            &[0x48, 0x89, 0xFE, 0xE8, 0x10, 0x00, 0x00, 0x00, 0xC3],
        );
        let steps = trace_forward(&insns, 0, "rdi", X86_64);
        assert_eq!(steps.len(), 3, "{steps:?}");
        assert_eq!(steps[1].note, "passed as arg0 (rdi) to call to 0x5018");
        assert_eq!(steps[2].note, "passed as arg1 (rsi) to call to 0x5018");

        // 32-bit x86 passes arguments on the stack: no argument registers.
        let insns = decode(
            &[0x89, 0xC3, 0xE8, 0x10, 0x00, 0x00, 0x00],
            0x4000,
            X86,
            false,
        )
        .expect("decode");
        let steps = trace_forward(&insns, 0, "eax", X86);
        assert!(steps.iter().all(|s| s.role != "call_arg"), "{steps:?}");
    }

    #[test]
    fn indirect_calls_separate_the_target_register_from_arguments() {
        // mov x20, x0 ; blr x20 ; ret — x20 jumps, x0 is arg0.
        let insns = decode_aarch64(0x1000, &[0xAA00_03F4, 0xD63F_0280, 0xD65F_03C0]);
        let steps = trace_forward(&insns, 0, "x0", AARCH64);
        assert_eq!(steps.len(), 3, "{steps:?}");
        assert_eq!(steps[1].note, "indirect call target (x20)");
        assert_eq!(steps[2].note, "passed as arg0 (x0) to indirect call");

        // mov rax, rdi ; call rax — rax jumps, rdi is arg0.
        let insns = decode_x86_64(0x6000, &[0x48, 0x89, 0xF8, 0xFF, 0xD0, 0xC3]);
        let steps = trace_forward(&insns, 0, "rdi", X86_64);
        assert_eq!(steps.len(), 3, "{steps:?}");
        assert_eq!(steps[1].note, "indirect call target (rax)");
        assert_eq!(steps[2].note, "passed as arg0 (rdi) to indirect call");

        // call rdi jumps through the traced value: that is the target, not an
        // argument, even when the call is the selected instruction.
        let insns = decode_x86_64(0x7000, &[0xFF, 0xD7, 0xC3]);
        let steps = trace_forward(&insns, 0, "rdi", X86_64);
        assert_eq!(steps.len(), 1, "{steps:?}");
        assert_eq!(steps[0].note, "indirect call target (rdi)");
    }

    #[test]
    fn thumb_movs_is_a_register_copy() {
        // movs r4, r0 ; movs r5, r4 ; nop — Thumb-1 `movs Rd, Rm` aliases.
        let insns =
            decode(&[0x04, 0x00, 0x25, 0x00, 0x00, 0xBF], 0x3000, ARM32, true).expect("decode");
        assert_eq!(insns[0].mnem, "movs");
        let (origin, _) = trace_backward(&insns, 1, "r5", ARM32);
        assert_eq!(origin, "function argument arg0 (r0)");
        let steps = trace_forward(&insns, 0, "r0", ARM32);
        assert_eq!(steps.len(), 2, "{steps:?}");
        assert_eq!(steps[1].address, 0x3002);
        assert_eq!(steps[1].role, "use");

        // The immediate form is not a copy of a tracked register.
        // movs r4, #1 ; nop
        let insns = decode(&[0x01, 0x24, 0x00, 0xBF], 0x3100, ARM32, true).expect("decode");
        assert!(!insns[0].is_copy(), "movs r4, #1 must not alias");
    }

    #[test]
    fn compact_stack_slots_parse_like_the_notes() {
        assert_eq!(
            canonical_target("[rbp-0x8]", X86_64).as_deref(),
            Some("[rbp-0x8]")
        );
        assert_eq!(
            canonical_target("[rbp-0x8]", X86_64),
            canonical_target("[rbp, #-0x8]", X86_64)
        );
        assert_eq!(
            canonical_target("[sp+0x8]", AARCH64).as_deref(),
            Some("[sp+0x8]")
        );
        assert_eq!(
            canonical_target("[x29-0x10]", AARCH64).as_deref(),
            Some("[x29-0x10]")
        );
        assert_eq!(
            canonical_target("[esp+4]", X86).as_deref(),
            Some("[esp+0x4]")
        );
        assert_eq!(canonical_target("[sp]", AARCH64).as_deref(), Some("[sp]"));

        // The compact form addresses the exact slot a decode reports in its
        // `stored to [...]` note.
        let insns = decode(&[0x8B, 0x44, 0x24, 0x04], 0x6000, X86, false).expect("decode");
        let slot = canonical_target("[esp+4]", X86).expect("slot");
        assert!(
            insns[0].mem_reads.contains(&slot),
            "{:?}",
            insns[0].mem_reads
        );
    }

    #[test]
    fn loading_from_a_tracked_slot_says_loaded_from() {
        // ldr x9, [sp, #8]
        let insns = decode_aarch64(0x1000, &[0xF940_07E9]);
        assert!(insns[0].mem_reads.contains("[sp+0x8]"));
        let steps = trace_forward(&insns, 0, "[sp+0x8]", AARCH64);
        assert_eq!(steps.len(), 1, "{steps:?}");
        assert_eq!(steps[0].role, "use");
        assert_eq!(steps[0].note, "loaded from [sp+0x8]");

        // The note names the slot the user asked for in either spelling.
        let slot = canonical_target("[sp, #8]", AARCH64).expect("slot");
        assert_eq!(slot, "[sp+0x8]");
    }
}
