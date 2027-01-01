//! What a register or a stack slot can hold, over every way through the
//! function. Recovery walks one way at a time and can miss that a block sets the
//! next state from something decided long before; a jump may only be fixed
//! when the state can hold no other value than the ones seen.
//!
//! Locals are taken to be addressed by one base register each, as compilers do.

use super::code::{Arch, Cond, Ins, Kind};
use super::effect::number;
use super::shape::{base_and_offset, location, register, slot, Function, Shape};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// More values than this are as good as any.
const MOST: usize = 8;

type Set = Option<BTreeSet<u64>>;

/// The places whose possible values are known. Any other may hold anything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Known(BTreeMap<String, BTreeSet<u64>>);

impl Known {
    fn get(&self, place: &str) -> Set {
        self.0.get(place).cloned()
    }

    fn set(&mut self, place: String, values: Set) {
        match values {
            Some(values) if values.len() <= MOST => self.0.insert(place, values),
            _ => self.0.remove(&place),
        };
    }

    /// What holds after either of two ways.
    fn merge(&self, other: &Known) -> Known {
        let both = self.0.iter().filter_map(|(place, a)| {
            let all: BTreeSet<u64> = a.union(other.0.get(place)?).copied().collect();
            (all.len() <= MOST).then(|| (place.clone(), all))
        });
        Known(both.collect())
    }
}

/// Where a run of instructions has got to. While a condition decides what
/// happens, its two sides are kept apart: `movwlt` and `movtlt` make one
/// number, not a mix with the old one.
#[derive(Clone)]
struct Point {
    known: Known,
    split: Option<(Cond, Known, Known)>,
}

impl Point {
    fn new(known: Known) -> Point {
        Point { known, split: None }
    }

    /// Where the sides of a condition meet again.
    fn join(&mut self) {
        if let Some((_, yes, no)) = self.split.take() {
            self.known = yes.merge(&no);
        }
    }

    fn done(mut self) -> Known {
        self.join();
        self.known
    }
}

fn frame_register(arch: Arch, name: &str) -> bool {
    match arch {
        Arch::A64 => matches!(name, "sp" | "x29"),
        Arch::A32 => matches!(name, "sp" | "r11"),
        Arch::Thumb => matches!(name, "sp" | "r7"),
        Arch::X64 | Arch::X86 => matches!(name, "rsp" | "rbp"),
    }
}

/// Whether an operand names the lower half of a 64-bit register.
fn narrow(arch: Arch, operand: &str) -> bool {
    match arch {
        Arch::A64 => operand.starts_with('w'),
        Arch::X64 => operand.starts_with('e') || operand.ends_with('d'),
        _ => true,
    }
}

/// The stack slot a memory operand names.
fn frame_slot(arch: Arch, operand: &str) -> Option<(String, i64)> {
    let place = location(arch, operand).filter(|p| p.starts_with('['))?;
    base_and_offset(arch, &place).filter(|(base, _)| frame_register(arch, base))
}

/// The stack address an instruction computes into another register.
fn address_of(arch: Arch, ins: &Ins) -> Option<(String, i64)> {
    let parts = ins.parts();
    let name = ins.mnemonic.trim_end_matches(".w");
    let signed = |text: &str| number(text).map(|n| n as i64);
    let (to, from, offset) = match (name, parts.as_slice()) {
        ("add" | "adds" | "addw", [to, from, at]) => (to, *from, signed(at)?),
        ("sub" | "subs" | "subw", [to, from, at]) => (to, *from, -signed(at)?),
        ("mov", [to, from]) => (to, *from, 0),
        ("lea", [to, from]) => {
            let (base, offset) = frame_slot(arch, &from[from.find('[')?..])?;
            let into = register(arch, to)?;
            return (!frame_register(arch, &into)).then_some((base, offset));
        }
        _ => return None,
    };
    let base = register(arch, from)?;
    let into = register(arch, to)?;
    (frame_register(arch, &base) && !frame_register(arch, &into)).then_some((base, offset))
}

pub(crate) struct Values<'a> {
    function: &'a Function,
    /// The word at an address, for the constants 32-bit ARM keeps beside code.
    word: &'a dyn Fn(u64) -> Option<u32>,
    /// The lowest stack offset from each base whose address is handed out:
    /// from there up, a slot can be written through a pointer.
    taken: BTreeMap<String, i64>,
    /// What is known where each block is entered; `None` if it is not reached.
    entries: Vec<Option<Known>>,
}

impl<'a> Values<'a> {
    pub(crate) fn of(function: &'a Function, word: &'a dyn Fn(u64) -> Option<u32>) -> Values<'a> {
        let mut taken: BTreeMap<String, i64> = BTreeMap::new();
        for (base, offset) in function
            .code
            .iter()
            .filter_map(|ins| address_of(function.arch, ins))
        {
            let lowest = taken.entry(base).or_insert(offset);
            *lowest = (*lowest).min(offset);
        }
        let mut values = Values {
            function,
            word,
            taken,
            entries: Vec::new(),
        };
        values.entries = match function.block_at(function.start) {
            Some(first) => values.flow(first, Known::default(), &|_| true),
            None => vec![None; function.blocks.len()],
        };
        values
    }

    fn block_out(&self, block: usize, known: Known) -> Known {
        let mut point = Point::new(known);
        for ins in self.function.instructions(block) {
            self.step(&mut point, ins);
        }
        point.done()
    }

    /// Follow every way from `first`, entered with `known`, through the blocks
    /// `within` lets in.
    fn flow(
        &self,
        first: usize,
        known: Known,
        within: &dyn Fn(usize) -> bool,
    ) -> Vec<Option<Known>> {
        let mut entries: Vec<Option<Known>> = vec![None; self.function.blocks.len()];
        entries[first] = Some(known);
        let mut queue = VecDeque::from([first]);
        while let Some(block) = queue.pop_front() {
            let Some(known) = entries[block].clone() else {
                continue;
            };
            let out = self.block_out(block, known);
            for &next in &self.function.blocks[block].succ {
                if !within(next) {
                    continue;
                }
                let merged = match &entries[next] {
                    None => out.clone(),
                    Some(old) => old.merge(&out),
                };
                if entries[next].as_ref() != Some(&merged) {
                    entries[next] = Some(merged);
                    queue.push_back(next);
                }
            }
        }
        entries
    }

    /// Whether the way out at `exit` of the case block at `head` is settled:
    /// on every one of the `routes` the walk took through the dispatcher, no
    /// compare can read more values from a place than the exit has `ways` on,
    /// counting only choices that block makes itself. Otherwise another run
    /// could go another way. Only what that block can do is followed, so a tail
    /// it shares with others does not bring their values along.
    pub(crate) fn settled(
        &self,
        shape: &Shape,
        head: u64,
        exit: u64,
        routes: &BTreeSet<Vec<u64>>,
        ways: usize,
    ) -> bool {
        let Some(out) = self.leaving(shape, head, exit) else {
            return false;
        };
        routes
            .iter()
            .all(|route| self.decided(route, out.clone(), ways))
    }

    /// What is known as the block at `head` leaves by way of `exit`.
    fn leaving(&self, shape: &Shape, head: u64, exit: u64) -> Option<Known> {
        let blocks = &self.function.blocks;
        let dispatch = |b: usize| shape.in_dispatch(blocks[b].start);
        let first = self.function.block_at(head)?;
        // What can already hold two values here was chosen somewhere else, and
        // says nothing about which way this block goes.
        let mut entry = self.entries[first].clone()?;
        entry.0.retain(|_, values| values.len() == 1);
        let region = self.flow(first, entry, &|b| !dispatch(b));
        let last = self.function.block_at(exit)?;
        Some(self.block_out(last, region[last].clone()?))
    }

    /// Whether every compare on `route`, run on the values in `known`, reads at
    /// most `ways` values from each place.
    fn decided(&self, route: &[u64], known: Known, ways: usize) -> bool {
        // Which flag-setting instructions have a condition read before the
        // next one overwrites the flags. An arithmetic instruction whose flags
        // nothing reads is not a decision here.
        let mut consumed = vec![false; route.len()];
        let mut setter: Option<usize> = None;
        for (i, &at) in route.iter().enumerate() {
            let Some(ins) = self.function.instruction(at) else {
                return false;
            };
            let reads_flags = ins.predicate.is_some()
                || matches!(ins.kind, Kind::Select(_))
                || ["adc", "sbc", "rsc", "ccmp", "ccmn"]
                    .iter()
                    .any(|p| ins.mnemonic.starts_with(p));
            if reads_flags {
                if let Some(at) = setter {
                    consumed[at] = true;
                }
            }
            if ins.sets_flags {
                setter = Some(i);
            }
        }
        let mut point = Point::new(known);
        for (i, &at) in route.iter().enumerate() {
            let Some(ins) = self.function.instruction(at) else {
                return false;
            };
            if (ins.sets_flags && consumed[i]) || matches!(ins.kind, Kind::Test { .. }) {
                point.join();
                let few = |v: &Set| v.as_ref().is_some_and(|v| v.len() <= ways);
                if !self.compared(&point.known, ins).iter().all(few) {
                    return false;
                }
            }
            self.step(&mut point, ins);
        }
        true
    }

    /// The values of the registers and slots a compare reads.
    fn compared(&self, known: &Known, ins: &Ins) -> Vec<Set> {
        let arch = self.function.arch;
        let parts = ins.parts();
        // `subs w9, w8, #5` compares too, and only writes its first operand.
        let skip = usize::from(!arch.is_x86() && parts.len() > 2);
        parts
            .iter()
            .skip(skip)
            .filter_map(|part| {
                if let Some(at) = part.find('[') {
                    Some(self.load(known, ins, &part[at..], 0))
                } else {
                    register(arch, part).map(|_| self.value(known, part))
                }
            })
            .collect()
    }

    fn step(&self, point: &mut Point, ins: &Ins) {
        if matches!(
            ins.kind,
            Kind::Jump(_) | Kind::Return | Kind::Trap | Kind::It | Kind::Test { .. }
        ) {
            return;
        }
        match ins.predicate {
            None => {
                point.join();
                self.run(&mut point.known, ins);
            }
            Some(cond) => {
                let paired = matches!(&point.split, Some((c, ..))
                    if *c == cond || c.opposite() == cond);
                if !paired {
                    point.join();
                    point.split = Some((cond, point.known.clone(), point.known.clone()));
                }
                if let Some((first, yes, no)) = &mut point.split {
                    self.run(if *first == cond { yes } else { no }, ins);
                }
            }
        }
        if ins.sets_flags {
            point.join();
        }
    }

    fn run(&self, known: &mut Known, ins: &Ins) {
        if let Kind::Call(_) = ins.kind {
            self.call(known);
        } else {
            self.apply(known, ins);
        }
    }

    /// A call leaves other values where the calling convention lets it.
    fn call(&self, known: &mut Known) {
        let saved = |name: &str| match self.function.arch {
            Arch::A64 => name
                .strip_prefix('x')
                .and_then(|n| n.parse::<u32>().ok())
                .is_some_and(|n| (19..=29).contains(&n)),
            Arch::A32 | Arch::Thumb => !matches!(name, "r0" | "r1" | "r2" | "r3" | "r12" | "lr"),
            Arch::X64 => matches!(name, "rbx" | "rbp" | "r12" | "r13" | "r14" | "r15"),
            Arch::X86 => matches!(name, "rbx" | "rbp" | "rsi" | "rdi"),
        };
        known
            .0
            .retain(|place, _| place.starts_with('[') || saved(place));
        self.pointer_write(known);
    }

    /// Something was written through a pointer: any slot whose address is out.
    fn pointer_write(&self, known: &mut Known) {
        let arch = self.function.arch;
        known.0.retain(|place, _| {
            !place.starts_with('[')
                || base_and_offset(arch, place)
                    .is_some_and(|(base, at)| self.taken.get(&base).is_none_or(|&low| at < low))
        });
    }

    fn value(&self, known: &Known, operand: &str) -> Set {
        let arch = self.function.arch;
        let cut = |v: u64| {
            if narrow(arch, operand) {
                v & 0xffff_ffff
            } else {
                v
            }
        };
        if matches!(operand, "wzr" | "xzr") {
            return Some(BTreeSet::from([0]));
        }
        if let Some(n) = number(operand) {
            return Some(BTreeSet::from([n]));
        }
        let values = known.get(&register(arch, operand)?)?;
        Some(values.into_iter().map(cut).collect())
    }

    /// Give a register operand its values; true if it was one.
    fn put(&self, known: &mut Known, operand: &str, values: Set, done: &mut Vec<String>) {
        let arch = self.function.arch;
        if let Some(name) = register(arch, operand) {
            let values = values.map(|v| {
                if narrow(arch, operand) {
                    v.into_iter().map(|v| v & 0xffff_ffff).collect()
                } else {
                    v
                }
            });
            done.push(name.clone());
            known.set(name, values);
        }
    }

    /// Store into the memory operand `to`, `after` bytes further on.
    fn store(&self, known: &mut Known, to: &str, after: i64, values: Set) {
        match frame_slot(self.function.arch, to) {
            Some((base, at)) => known.set(slot(self.function.arch, &base, at + after), values),
            None => self.pointer_write(known),
        }
    }

    fn load(&self, known: &Known, ins: &Ins, from: &str, after: i64) -> Set {
        let arch = self.function.arch;
        if arch.is_arm32() {
            if let Some(offset) = from
                .strip_prefix("[pc, ")
                .and_then(|p| p.strip_suffix(']'))
                .and_then(number)
            {
                let base = match arch {
                    Arch::Thumb => (ins.address + 4) & !3,
                    _ => ins.address + 8,
                };
                let word = (self.word)(base.wrapping_add(offset))?;
                return Some(BTreeSet::from([word.into()]));
            }
        }
        let (base, at) = frame_slot(arch, from)?;
        known.get(&slot(arch, &base, at + after))
    }

    fn apply(&self, known: &mut Known, ins: &Ins) {
        let arch = self.function.arch;
        let mut name = ins.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        // `moveq` is `mov` when it happens.
        if let (true, Some(cond)) = (arch.is_arm32(), ins.predicate) {
            if name.len() > 2 && Cond::arm(&name[name.len() - 2..]) == Some(cond) {
                name = &name[..name.len() - 2];
            }
        }
        let parts = ins.parts();
        if matches!(name, "cmp" | "cmn" | "tst" | "teq" | "test" | "nop") {
            return;
        }
        let mut done = Vec::new();
        let memory = parts.iter().position(|p| p.contains('['));
        match (name, parts.as_slice()) {
            ("mov", [to, from]) if arch.is_x86() && to.contains('[') => {
                let values = self.value(known, from);
                // Narrower stores leave part of the slot as it was.
                let whole = to.starts_with("dword") || to.starts_with("qword");
                self.store(known, to, 0, values.filter(|_| whole));
            }
            ("str" | "stur", [from, to]) if to.contains('[') => {
                let values = self.value(known, from);
                self.store(known, to, 0, values);
            }
            ("stp" | "strd", [a, b, to]) => {
                let size = if a.starts_with('x') { 8 } else { 4 };
                let (first, second) = (self.value(known, a), self.value(known, b));
                self.store(known, to, 0, first);
                self.store(known, to, size, second);
            }
            ("ldr" | "ldur", [to, from]) if from.starts_with('[') => {
                let values = self.load(known, ins, from, 0);
                self.put(known, to, values, &mut done);
            }
            ("ldp" | "ldrd", [a, b, from]) => {
                let size = if a.starts_with('x') { 8 } else { 4 };
                let (first, second) = (
                    self.load(known, ins, from, 0),
                    self.load(known, ins, from, size),
                );
                self.put(known, a, first, &mut done);
                self.put(known, b, second, &mut done);
            }
            ("mov", [to, from]) if arch.is_x86() && from.contains('[') => {
                let values = self.load(known, ins, &from[from.find('[').unwrap_or(0)..], 0);
                self.put(known, to, values, &mut done);
            }
            ("mov" | "movs" | "movz" | "movw" | "movabs" | "adr" | "adrp", [to, from]) => {
                let values = self.value(known, from);
                self.put(known, to, values, &mut done);
            }
            ("movk" | "movt", [to, part, rest @ ..]) => {
                let shift = rest
                    .first()
                    .and_then(|text| text.strip_prefix("lsl "))
                    .and_then(number)
                    .unwrap_or(if name == "movt" { 16 } else { 0 })
                    & 48;
                let values = number(part).and_then(|part| {
                    let old = known.get(&register(arch, to)?)?;
                    let put = |v: u64| v & !(0xffff << shift) | (part & 0xffff) << shift;
                    Some(old.into_iter().map(put).collect())
                });
                self.put(known, to, values, &mut done);
            }
            ("csel", [to, a, b, ..]) => {
                let values = self.either(known, a, b);
                self.put(known, to, values, &mut done);
            }
            ("cset", [to, ..]) => {
                self.put(known, to, Some(BTreeSet::from([0, 1])), &mut done);
            }
            (_, [to, from]) if arch.is_x86() && name.starts_with("cmov") => {
                let values = self.either(known, to, from);
                self.put(known, to, values, &mut done);
            }
            // Anything else that stores, and anything that writes memory on x86.
            _ => {
                let writes_memory = if arch.is_x86() {
                    memory == Some(0) && !matches!(name, "push" | "jmp" | "call" | "bt")
                } else {
                    name.starts_with("st") || name.starts_with("vst")
                };
                if writes_memory {
                    let to = memory.map_or("", |at| parts[at]);
                    self.store(known, to, 0, None);
                }
            }
        }
        // Whatever else it writes can be anything.
        for name in ins.writes.iter().filter(|w| !done.contains(w)) {
            known.0.remove(name);
        }
        // A moved stack or frame pointer renames every slot under it.
        for base in ins.writes.iter().filter(|w| frame_register(arch, w)) {
            let under = format!("[{base}");
            known.0.retain(|place, _| !place.starts_with(&under));
        }
    }

    fn either(&self, known: &Known, a: &str, b: &str) -> Set {
        let mut values = self.value(known, a)?;
        values.extend(self.value(known, b)?);
        Some(values)
    }
}
