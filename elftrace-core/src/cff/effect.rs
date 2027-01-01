//! What a dispatcher does besides choosing the next block. Optimized builds
//! often move values between registers there, and a direct jump would skip
//! those moves.

use super::code::{Arch, Ins, Kind};
use super::shape::{location, register, Function};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    /// What the register held where the look back began.
    Held(String),
    /// The low half of a value, with zeros above it.
    Low(Box<Value>),
    Number(u64),
    /// Something made by the instruction at this address.
    Made(u64),
}

impl Value {
    fn low(self) -> Value {
        match self {
            Value::Number(n) => Value::Number(n & 0xffff_ffff),
            Value::Low(inner) => Value::Low(inner),
            other => Value::Low(Box::new(other)),
        }
    }

    fn whole(&self) -> &Value {
        match self {
            Value::Low(inner) => inner,
            other => other,
        }
    }
}

/// Whether a number looks like the name a flattening tool gives a state: a
/// 32-bit value that uses both halves, or a 64-bit one that uses most of its
/// four. A program's own constants are mostly small.
pub(crate) fn state_like(value: u64) -> bool {
    let used = |shift: u32| ![0, 0xffff].contains(&((value >> shift) & 0xffff));
    match value >> 32 {
        0 | 0xffff_ffff => used(0) && used(16),
        _ => [0, 16, 32, 48].into_iter().filter(|&s| used(s)).count() >= 3,
    }
}

/// Whether an operand names the lower half of a 64-bit register.
fn narrow(arch: Arch, operand: &str) -> bool {
    match arch {
        Arch::A64 => operand.starts_with('w'),
        Arch::X64 => operand.starts_with('e') || operand.ends_with('d'),
        _ => false,
    }
}

pub(crate) fn number(text: &str) -> Option<u64> {
    let text = text.trim().strip_prefix('#').unwrap_or(text.trim());
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let value = match digits.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => digits.parse(),
    }
    .ok()?;
    Some(if negative {
        value.wrapping_neg()
    } else {
        value
    })
}

#[derive(Default, Clone)]
struct Registers {
    held: BTreeMap<String, Value>,
    /// Memory slots written on the way.
    slots: BTreeMap<String, Value>,
    /// The registers the instruction being looked at was given a value for.
    put: Vec<String>,
    /// The last instruction was `call next`, whose `pop` follows.
    pc_setup: bool,
}

impl Registers {
    fn get(&self, name: &str) -> Value {
        self.held
            .get(name)
            .cloned()
            .unwrap_or_else(|| Value::Held(name.to_string()))
    }

    fn put(&mut self, arch: Arch, operand: &str, value: Value) {
        if let Some(name) = register(arch, operand) {
            let value = if narrow(arch, operand) {
                value.low()
            } else {
                value
            };
            self.put.push(name.clone());
            self.held.insert(name, value);
        }
    }

    fn store(&mut self, arch: Arch, from: &str, to: &str) {
        if let (Some(source), Some(slot)) = (register(arch, from), location(arch, to)) {
            let value = self.get(&source);
            self.slots.insert(slot, value);
        }
    }

    fn run(&mut self, arch: Arch, ins: &Ins) {
        self.put.clear();
        if arch.is_x86() && matches!(ins.kind, Kind::Call(Some(to)) if to == ins.next()) {
            self.pc_setup = true;
            return;
        }
        if self.pc_setup && arch.is_x86() && ins.mnemonic.starts_with("pop") {
            self.pc_setup = false;
            if let Some(reg) = ins
                .parts()
                .first()
                .and_then(|first| super::shape::register(arch, first))
            {
                self.put.push(reg.clone());
                self.held.insert(reg, Value::Made(ins.address));
            }
            return;
        }
        self.pc_setup = false;
        self.follow(arch, ins);
        // Whatever else it writes, a base moved on or a second result, is new.
        for name in &ins.writes {
            if !self.put.contains(name) {
                self.held.insert(name.clone(), Value::Made(ins.address));
            }
        }
    }

    /// The values the operands show.
    fn follow(&mut self, arch: Arch, ins: &Ins) {
        if matches!(
            ins.kind,
            Kind::Jump(_) | Kind::Return | Kind::It | Kind::Trap
        ) {
            return;
        }
        let made = Value::Made(ins.address);
        if let Kind::Call(target) = ins.kind {
            if arch.is_x86() && target == Some(ins.next()) {
                // `call next` only reads the program counter.
                return;
            }
            let changed: &[&str] = match arch {
                Arch::A64 => &[
                    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11",
                    "x12", "x13", "x14", "x15", "x16", "x17",
                ],
                Arch::A32 | Arch::Thumb => &["r0", "r1", "r2", "r3", "r12"],
                Arch::X64 => &["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"],
                Arch::X86 => &["rax", "rcx", "rdx"],
            };
            for name in changed {
                self.held.insert((*name).to_string(), made.clone());
                self.put.push((*name).to_string());
            }
            return;
        }
        let name = ins.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        let parts = ins.parts();
        if matches!(
            name,
            "cmp" | "cmn" | "tst" | "teq" | "test" | "ccmp" | "ccmn" | "nop" | "push"
        ) {
            return;
        }
        if name.starts_with("st") {
            if let [from, to, ..] = parts.as_slice() {
                self.store(arch, from, to);
            }
            return;
        }
        // A predicated write may not happen: it counts as something new.
        let sure = ins.predicate.is_none();
        match (name, parts.as_slice()) {
            // x86 loads and stores with `mov`.
            ("mov", [to, from]) if arch.is_x86() && to.contains('[') => {
                self.store(arch, from, to);
            }
            ("mov" | "ldr" | "ldur", [to, from]) if sure && from.contains('[') => {
                let value = location(arch, from)
                    .and_then(|slot| self.slots.get(&slot).cloned())
                    .unwrap_or(made);
                self.put(arch, to, value);
            }
            ("mov" | "movs" | "movw" | "movz" | "movn", [to, from]) if sure => {
                let value = match number(from) {
                    Some(n) => Value::Number(n),
                    None if matches!(*from, "wzr" | "xzr") => Value::Number(0),
                    None => register(arch, from).map_or(made, |source| self.get(&source)),
                };
                self.put(arch, to, value);
            }
            ("movk" | "movt", [to, value, rest @ ..]) if sure => {
                let shift = match rest.first() {
                    Some(text) => text.strip_prefix("lsl ").and_then(number).unwrap_or(0),
                    None if name == "movt" => 16,
                    None => 0,
                };
                let before = register(arch, to).map(|r| self.get(&r));
                let value = match (before.as_ref().map(Value::whole), number(value)) {
                    (Some(Value::Number(old)), Some(new)) => {
                        Value::Number(old & !(0xffff << shift) | new << shift)
                    }
                    _ => made,
                };
                self.put(arch, to, value);
            }
            ("ldp" | "ldrd", [a, b, ..]) => {
                self.put(arch, a, made.clone());
                self.put(arch, b, made);
            }
            (_, [to, ..]) => self.put(arch, to, made),
            _ => {}
        }
    }
}

/// Whether anything reads the upper half of `name`.
fn read_wide(function: &Function, name: &str) -> bool {
    let arch = function.arch;
    function.code.iter().any(|ins| {
        let parts = ins.parts();
        parts.iter().enumerate().any(|(at, operand)| {
            (at > 0 || operand.contains('['))
                && operand
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|word| {
                        !narrow(arch, word) && register(arch, word).as_deref() == Some(name)
                    })
        })
    })
}

/// The registers that `dispatcher`, run after `block`, gives another value.
pub(crate) fn changed(function: &Function, block: &[&Ins], dispatcher: &[&Ins]) -> Vec<String> {
    let mut before = Registers::default();
    for ins in block {
        before.run(function.arch, ins);
    }
    let mut after = before.clone();
    for ins in dispatcher {
        after.run(function.arch, ins);
    }
    after
        .held
        .iter()
        .filter(|(name, value)| {
            let was = before.get(name);
            was != **value && (was.whole() != value.whole() || read_wide(function, name))
        })
        .map(|(name, _)| name.clone())
        .collect()
}
