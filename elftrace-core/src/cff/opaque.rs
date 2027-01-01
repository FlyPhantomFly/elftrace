//! Bogus control flow: conditional branches that go the same way every time,
//! because their condition is made of constants and of data that nothing
//! writes. Obfuscator-LLVM adds such tests on globals (`x * (x - 1) % 2`,
//! `y < 10`) so that code that never runs looks alive.
//!
//! Each function is walked with the values that are the same on every run,
//! one instruction at a time in the emulator. A global counts as never written
//! only when no instruction of the library stores into it and its address goes
//! nowhere it cannot be followed.
//!
//! The idea follows the BcfClean script of ghidra-deobfuscation-lab (see the
//! notice in `mod.rs`), which asks only whether something stores into the
//! global directly.

use super::code::{Arch, Cond, Ins, Kind};
use super::patch::{access, jump, same_runs};
use super::run::{Image, Machine};
use super::shape::{register, Function, Shape};
use super::{Loaded, Reader, MAX_FUNCTION};
use crate::decompiler::FunctionRange;
use crate::elf_parser::ElfContext;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::sync::{Arc, LazyLock, Mutex};
use unicorn_engine::{RegisterARM, RegisterARM64, RegisterX86};

/// Functions a scan looks at before it stops.
pub const MAX_SCANNED: usize = 100_000;
/// Frame addresses are within this of where the stack began.
const FRAME: u64 = 0x1_0000;
/// Times a block may be walked, for each block of its function.
const ROUNDS: usize = 64;

/// What a value is, apart from its number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Known {
    /// The same number wherever the library is loaded.
    Number(u64),
    /// A place in the image: it moves with the load address.
    Placed(u64),
    /// A place on the stack, from where the stack began.
    Frame(i64),
}

#[derive(Debug, Clone, PartialEq)]
struct Value {
    known: Known,
    /// The writable globals it was computed from.
    from: BTreeSet<u64>,
}

impl Value {
    fn of(known: Known) -> Value {
        Value {
            known,
            from: BTreeSet::new(),
        }
    }

    /// Both ways into a block bring the same value, or there is none.
    fn meet(&self, other: &Value) -> Option<Value> {
        (self.known == other.known).then(|| Value {
            known: self.known,
            from: &self.from | &other.from,
        })
    }
}

/// Who may hold an address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Holder {
    Register(String),
    Slot(i64),
}

/// What an address may point at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    Image(u64),
    Stack(i64),
}

impl Known {
    fn place(self) -> Option<Place> {
        match self {
            Known::Number(_) => None,
            Known::Placed(at) => Some(Place::Image(at)),
            Known::Frame(at) => Some(Place::Stack(at)),
        }
    }
}

/// Addresses one holder is followed for. Past this they are given up.
const MOST_PLACES: usize = 16;

#[derive(Debug, Clone, Default, PartialEq)]
struct State {
    registers: BTreeMap<String, Value>,
    /// The condition bits, and the globals they came from.
    flags: Option<(u64, BTreeSet<u64>)>,
    /// What was stored last at a place on the stack: its size and value.
    slots: BTreeMap<i64, (usize, Option<Value>)>,
    /// What a register or a slot may point at, on some way here.
    may: BTreeMap<Holder, BTreeSet<Place>>,
    /// From here up, a stack slot's address has been handed out.
    taken: Option<i64>,
    /// Slots written through the frame pointer. No compiler puts a call's
    /// arguments there, which matters where they all go on the stack.
    locals: BTreeSet<i64>,
}

impl State {
    fn meet(&self, other: &State) -> State {
        let registers = self
            .registers
            .iter()
            .filter_map(|(name, a)| Some((name.clone(), a.meet(other.registers.get(name)?)?)))
            .collect();
        let flags = match (&self.flags, &other.flags) {
            (Some((a, from)), Some((b, also))) if a == b => Some((*a, from | also)),
            _ => None,
        };
        let mut slots = BTreeMap::new();
        for (at, (size, a)) in &self.slots {
            if let Some((other_size, b)) = other.slots.get(at) {
                let value = match (a, b) {
                    (Some(a), Some(b)) if size == other_size => a.meet(b),
                    _ => None,
                };
                slots.insert(*at, (*size.min(other_size), value));
            }
        }
        let mut may = self.may.clone();
        for (holder, places) in &other.may {
            may.entry(holder.clone()).or_default().extend(places);
        }
        State {
            registers,
            flags,
            slots,
            may,
            taken: self.taken.into_iter().chain(other.taken).min(),
            locals: &self.locals & &other.locals,
        }
    }
}

/// What the walks saw of writes and of addresses going astray.
#[derive(Debug, Default)]
struct Touched {
    /// `(address, length) -> the instruction`.
    writes: BTreeMap<(u64, u64), u64>,
    /// An address that can no longer be followed, and where that happened.
    escapes: BTreeMap<u64, u64>,
    /// A function that could not be walked, so nothing is known.
    unread: Option<String>,
}

/// The file, as far as fixed data goes.
struct File<'a> {
    ctx: &'a ElfContext,
    image: &'a Image,
    reader: Reader<'a>,
    /// Loaded writable and left writable.
    writable: Vec<(u64, u64)>,
    /// The sections that are loaded.
    sections: Vec<(u64, u64)>,
    /// Data symbols, start to end.
    objects: BTreeMap<u64, u64>,
    /// Slots the loader fills, and whether with an address inside the file.
    slots: BTreeMap<u64, bool>,
    width: u64,
    /// Argument registers each callee reads, as bits.
    reads: HashMap<u64, u16>,
}

/// `(start, end)` of the writable segments, without what is read-only once
/// relocated.
fn writable_ranges(raw: &[u8]) -> Result<Vec<(u64, u64)>, String> {
    use object::read::elf::{FileHeader, ProgramHeader};
    use object::{Object, ObjectSegment, SegmentFlags};
    let obj = object::File::parse(raw).map_err(|e| format!("Failed to parse ELF: {e}"))?;
    let mut ranges: Vec<(u64, u64)> = obj
        .segments()
        .filter(|segment| {
            matches!(segment.flags(), SegmentFlags::Elf { p_flags, .. } if p_flags.0 & 2 != 0)
        })
        .map(|segment| {
            (
                segment.address(),
                segment.address().saturating_add(segment.size()),
            )
        })
        .collect();
    fn relro<E: FileHeader>(header: &E, raw: &[u8]) -> Vec<(u64, u64)> {
        let Ok(endian) = header.endian() else {
            return Vec::new();
        };
        header
            .program_headers(endian, raw)
            .unwrap_or(&[])
            .iter()
            .filter(|h| h.p_type(endian) == object::elf::PT_GNU_RELRO)
            .map(|h| {
                let start: u64 = h.p_vaddr(endian).into();
                let size: u64 = h.p_memsz(endian).into();
                (start, start.saturating_add(size))
            })
            .collect()
    }
    let read_only = if obj.is_64() {
        object::elf::FileHeader64::<object::Endianness>::parse(raw)
            .map(|h| relro(h, raw))
            .unwrap_or_default()
    } else {
        object::elf::FileHeader32::<object::Endianness>::parse(raw)
            .map(|h| relro(h, raw))
            .unwrap_or_default()
    };
    for (from, to) in read_only {
        ranges = ranges
            .into_iter()
            .flat_map(|(start, end)| {
                let before = (start, end.min(from));
                let after = (start.max(to), end);
                [before, after]
            })
            .filter(|(start, end)| start < end)
            .collect();
    }
    Ok(ranges)
}

impl<'a> File<'a> {
    fn new(ctx: &'a ElfContext, image: &'a Image) -> Result<File<'a>, String> {
        use object::{Object, ObjectSection, ObjectSymbol, SymbolKind};
        let obj =
            object::File::parse(&*ctx.raw).map_err(|e| format!("Failed to parse ELF: {e}"))?;
        let mut objects = BTreeMap::new();
        for symbol in obj.symbols().chain(obj.dynamic_symbols()) {
            if symbol.kind() == SymbolKind::Data && symbol.size() > 0 && symbol.address() > 0 {
                objects.insert(
                    symbol.address(),
                    symbol.address().saturating_add(symbol.size()),
                );
            }
        }
        let sections: Vec<(u64, u64)> = obj
            .sections()
            .filter(|s| s.address() != 0 && s.size() != 0)
            .map(|s| (s.address(), s.address().saturating_add(s.size())))
            .collect();
        let symbol_address = crate::relocs::symbol_addresses(&obj);
        let relocations = crate::relocs::read(&obj).entries;
        // Without section headers, the sizes of the globals the loader is told
        // about are still in the dynamic symbol table.
        if sections.is_empty() {
            if let Some(dynamic) = crate::relocs::Dynamic::parse(&ctx.raw) {
                for r in relocations.iter().filter(|r| r.symbol != 0) {
                    if let Some((address, size)) = dynamic.data_symbol(&ctx.raw, r.symbol) {
                        objects.insert(address, address.saturating_add(size));
                    }
                }
            }
        }
        let slots = relocations
            .iter()
            .map(|r| {
                let inside = r.symbol == 0 || symbol_address(r.symbol).is_some();
                (r.at, inside)
            })
            .collect();
        Ok(File {
            ctx,
            image,
            reader: Reader::new(ctx, image)?,
            writable: writable_ranges(&ctx.raw)?,
            sections,
            objects,
            slots,
            width: if obj.is_64() { 8 } else { 4 },
            reads: HashMap::new(),
        })
    }

    fn is_writable(&self, address: u64, length: u64) -> bool {
        self.writable
            .iter()
            .any(|&(start, end)| address < end && start < address.saturating_add(length))
    }

    /// A read from the image that gives the same on every run: the global it
    /// read, if a writable one, and whether it read an address. `None` when
    /// what is there cannot be relied on.
    fn fixed(&self, address: u64, size: usize, barred: &BTreeSet<u64>) -> Option<(bool, bool)> {
        self.image.read(address, size)?;
        let end = address + size as u64;
        let mut placed = false;
        for (&at, &inside) in self
            .slots
            .range(address.saturating_sub(self.width - 1)..end)
        {
            // Half of an address, or one the file does not have.
            if at != address || size as u64 != self.width || !inside {
                return None;
            }
            placed = true;
        }
        let writable = self.is_writable(address, size as u64);
        if writable && barred.contains(&address) {
            return None;
        }
        Some((writable, placed))
    }

    fn object_at(&self, address: u64) -> Option<(u64, u64)> {
        let (&start, &end) = self.objects.range(..=address).next_back()?;
        (address < end).then_some((start, end))
    }

    fn section_of(&self, address: u64) -> Option<usize> {
        self.sections
            .iter()
            .position(|&(start, end)| start <= address && address < end)
    }

    /// Whether whoever holds `pointer` could write the global at `global`.
    fn reaches(&self, pointer: u64, global: u64) -> bool {
        // A number or a pointer of its own is written only through its own
        // address.
        if let Some((start, end)) = self.object_at(global) {
            if end - start <= 8 {
                return (start..end).contains(&pointer);
            }
        }
        if !self.sections.is_empty() && self.section_of(pointer) != self.section_of(global) {
            return false;
        }
        match self.object_at(pointer) {
            Some((start, end)) => (start..end).contains(&global),
            // Nothing says how large the thing is.
            None => pointer <= global && global - pointer < 0x1000,
        }
    }

    /// Why the `size` bytes at `global` may change, if they may.
    fn why_written(&self, touched: &Touched, global: u64, size: u64) -> Option<String> {
        if let Some(why) = &touched.unread {
            return Some(why.clone());
        }
        for (&(at, length), &site) in &touched.writes {
            if at < global + size && global < at + length {
                return Some(format!("it is written at {site:#x}"));
            }
        }
        for (&pointer, &site) in &touched.escapes {
            if self.reaches(pointer, global) {
                return Some(format!(
                    "its address leaves what can be followed at {site:#x}, so it may be written"
                ));
            }
        }
        None
    }

    fn name_of_data(&self, address: u64) -> Option<String> {
        use object::{Object, ObjectSymbol};
        let obj = object::File::parse(&*self.ctx.raw).ok()?;
        let name = obj
            .symbols()
            .chain(obj.dynamic_symbols())
            .find(|s| s.address() == address && s.size() > 0)
            .and_then(|s| s.name().ok().map(str::to_string));
        name.filter(|n| !n.is_empty())
    }

    /// Which argument registers a call of `target` reads, as bits.
    fn argument_reads(&mut self, target: Option<u64>, arch: Arch, depth: usize) -> u16 {
        const ALL: u16 = u16::MAX;
        let Some(target) = target else {
            return ALL;
        };
        if let Some(&mask) = self.reads.get(&target) {
            return mask;
        }
        let first = |n: usize| if n >= 16 { ALL } else { (1u16 << n) - 1 };
        if let Some(name) = self.reader.stubs.get(&target).copied() {
            let name = name.split('@').next().unwrap_or(name);
            // A variadic one reads what it is told to.
            let variadic = [
                "printf", "scanf", "log", "exec", "ioctl", "fcntl", "syscall",
            ]
            .iter()
            .any(|part| name.contains(part));
            let mask = match crate::decompiler::codegen::libc_arity(name) {
                Some(n) if !variadic => first(n),
                _ => ALL,
            };
            self.reads.insert(target, mask);
            return mask;
        }
        if depth == 0 {
            return ALL;
        }
        // While it is being looked at, a call of itself reads everything.
        self.reads.insert(target, ALL);
        let mask = self.callee_reads(target, arch, depth).unwrap_or(ALL);
        self.reads.insert(target, mask);
        mask
    }

    /// The argument registers a function of this library reads before it has
    /// given them a value.
    fn callee_reads(&mut self, target: u64, arch: Arch, depth: usize) -> Option<u16> {
        let range = crate::decompiler::find_function_range(self.ctx, target);
        if range.start != target {
            return None;
        }
        let loaded = self
            .reader
            .read(&range, arch == Arch::Thumb, super::TableMode::None)
            .ok()?;
        let function = &loaded.function;
        if function.code.iter().any(system_call) {
            return Some(u16::MAX);
        }
        let names = arguments(arch);
        let mut needed = vec![0u16; function.blocks.len()];
        loop {
            let mut changed = false;
            for b in (0..function.blocks.len()).rev() {
                let block = &function.blocks[b];
                let mut live = block.succ.iter().fold(0, |all, &s| all | needed[s]);
                for ins in function.instructions(b).iter().rev() {
                    match ins.kind {
                        Kind::Call(to) => {
                            live |= self.argument_reads(to, arch, depth - 1);
                        }
                        // A jump out, or one nothing is known about.
                        Kind::Jump(to) if to.is_none_or(|t| !function.contains(t)) => {
                            if block.succ.is_empty() {
                                live |= self.argument_reads(to, arch, depth - 1);
                            }
                        }
                        _ => {
                            for (i, name) in names.iter().enumerate() {
                                let (reads, writes) = access(arch, ins, name);
                                if writes && ins.predicate.is_none() {
                                    live &= !(1 << i);
                                }
                                if reads || ins.reads.iter().any(|r| r == name) {
                                    live |= 1 << i;
                                }
                            }
                        }
                    }
                }
                if live != needed[b] {
                    needed[b] = live;
                    changed = true;
                }
            }
            if !changed {
                return needed.first().copied();
            }
        }
    }
}

/// The registers arguments are passed in.
fn arguments(arch: Arch) -> &'static [&'static str] {
    match arch {
        Arch::A64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8"],
        Arch::A32 | Arch::Thumb => &["r0", "r1", "r2", "r3"],
        Arch::X64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9", "rax"],
        Arch::X86 => &["rax", "rcx", "rdx"],
    }
}

fn clobbered(arch: Arch) -> &'static [&'static str] {
    match arch {
        Arch::A64 => &[
            "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
            "x14", "x15", "x16", "x17", "x18", "x30",
        ],
        Arch::A32 | Arch::Thumb => &["r0", "r1", "r2", "r3", "r12", "lr"],
        Arch::X64 => &["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"],
        Arch::X86 => &["rax", "rcx", "rdx"],
    }
}

fn returned(arch: Arch) -> &'static [&'static str] {
    match arch {
        Arch::A64 => &["x0", "x1"],
        Arch::A32 | Arch::Thumb => &["r0", "r1"],
        Arch::X64 | Arch::X86 => &["rax", "rdx"],
    }
}

fn register_id(arch: Arch, name: &str) -> Option<i32> {
    use RegisterARM as R;
    use RegisterARM64 as A;
    use RegisterX86 as X;
    let number = |prefix: char| name.strip_prefix(prefix)?.parse::<usize>().ok();
    match arch {
        Arch::A64 if name == "sp" => Some(A::SP.into()),
        Arch::A64 => {
            const ALL: [A; 31] = [
                A::X0,
                A::X1,
                A::X2,
                A::X3,
                A::X4,
                A::X5,
                A::X6,
                A::X7,
                A::X8,
                A::X9,
                A::X10,
                A::X11,
                A::X12,
                A::X13,
                A::X14,
                A::X15,
                A::X16,
                A::X17,
                A::X18,
                A::X19,
                A::X20,
                A::X21,
                A::X22,
                A::X23,
                A::X24,
                A::X25,
                A::X26,
                A::X27,
                A::X28,
                A::X29,
                A::X30,
            ];
            ALL.get(number('x')?).map(|&r| r.into())
        }
        Arch::A32 | Arch::Thumb => match name {
            "sp" => Some(R::SP.into()),
            "lr" => Some(R::LR.into()),
            _ => {
                const ALL: [R; 13] = [
                    R::R0,
                    R::R1,
                    R::R2,
                    R::R3,
                    R::R4,
                    R::R5,
                    R::R6,
                    R::R7,
                    R::R8,
                    R::R9,
                    R::R10,
                    R::R11,
                    R::R12,
                ];
                ALL.get(number('r')?).map(|&r| r.into())
            }
        },
        Arch::X64 | Arch::X86 => {
            const NAMES: [&str; 16] = [
                "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11",
                "r12", "r13", "r14", "r15",
            ];
            const LONG: [X; 16] = [
                X::RAX,
                X::RBX,
                X::RCX,
                X::RDX,
                X::RSI,
                X::RDI,
                X::RBP,
                X::RSP,
                X::R8,
                X::R9,
                X::R10,
                X::R11,
                X::R12,
                X::R13,
                X::R14,
                X::R15,
            ];
            const SHORT: [X; 8] = [
                X::EAX,
                X::EBX,
                X::ECX,
                X::EDX,
                X::ESI,
                X::EDI,
                X::EBP,
                X::ESP,
            ];
            let at = NAMES.iter().position(|&n| n == name)?;
            if arch == Arch::X64 {
                Some(LONG[at].into())
            } else {
                SHORT.get(at).map(|&r| r.into())
            }
        }
    }
}

/// The condition bits of the flags register.
fn flag_bits(arch: Arch) -> u64 {
    if arch.is_x86() {
        0x8d5
    } else {
        0xf000_0000
    }
}

fn stack_pointer(arch: Arch) -> &'static str {
    if arch.is_x86() {
        "rsp"
    } else {
        "sp"
    }
}

/// What an instruction names, sorted by how it uses it.
struct Uses {
    /// Read for their value.
    data: Vec<String>,
    /// Read to say where memory is.
    address: Vec<String>,
    written: Vec<String>,
    /// Bases that are moved on by the access.
    moved: Vec<String>,
    memory: bool,
    /// It touches something that is not followed: a vector register, a system
    /// register.
    opaque: bool,
}

fn words(arch: Arch, text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter_map(move |word| register(arch, word))
        .filter(|name| name != "pc")
}

fn push_new(list: &mut Vec<String>, name: String) {
    if !list.contains(&name) {
        list.push(name);
    }
}

/// The registers an instruction gives a value, not counting a moved base.
fn destinations(arch: Arch, ins: &Ins, parts: &[&str]) -> Vec<String> {
    let name = ins.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
    let at = |i: usize| -> Vec<String> {
        parts
            .get(i)
            .filter(|p| !p.contains('['))
            .and_then(|p| register(arch, p.trim_end_matches('!')))
            .into_iter()
            .collect()
    };
    let all = || -> Vec<String> { words(arch, &ins.operands).collect() };
    if matches!(ins.kind, Kind::Test { .. }) {
        return Vec::new();
    }
    if arch.is_x86() {
        return match name {
            "cmp" | "test" | "bt" | "push" => Vec::new(),
            "xchg" | "xadd" | "cmpxchg" => all(),
            _ => at(0),
        };
    }
    if ["cmp", "cmn", "tst", "teq", "ccmp", "ccmn"]
        .iter()
        .any(|m| name.starts_with(m))
    {
        return Vec::new();
    }
    if parts.iter().any(|p| p.starts_with('{')) {
        // A list is read by a push and a store, and written by the others.
        return if name.starts_with("pop") || name.starts_with("ldm") {
            parts
                .iter()
                .filter(|p| p.starts_with('{') || p.ends_with('}'))
                .chain(parts.iter().skip_while(|p| !p.starts_with('{')))
                .flat_map(|p| words(arch, p))
                .collect()
        } else {
            Vec::new()
        };
    }
    let pair = [
        "ldp", "ldnp", "ldxp", "ldaxp", "ldrd", "ldrexd", "umull", "smull",
    ]
    .iter()
    .any(|m| name.starts_with(m))
        || ["umlal", "smlal", "umaal"]
            .iter()
            .any(|m| name.starts_with(m));
    // `umull x0, w1, w2` of AArch64 has one destination.
    if pair && !(arch == Arch::A64 && name.contains("mul")) {
        return [at(0), at(1)].concat();
    }
    if parts.iter().any(|p| p.contains('[')) {
        if name.starts_with("stx") || name.starts_with("stlx") || name.starts_with("strex") {
            return at(0);
        }
        if name.starts_with("st") {
            return Vec::new();
        }
        // An atomic writes more than its first operand.
        if !["ldr", "ldu", "lda", "ldx"]
            .iter()
            .any(|m| name.starts_with(m))
        {
            return all();
        }
    }
    if name.starts_with("push") || name.starts_with("stm") {
        return Vec::new();
    }
    at(0)
}

fn uses(arch: Arch, ins: &Ins) -> Uses {
    let parts = ins.parts();
    let name = ins.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
    let vector = parts.iter().any(|p| {
        if arch.is_x86() {
            p.contains("mm") || p.starts_with("st(") || p.contains("fs:") || p.contains("gs:")
        } else {
            let p = p.trim_start_matches('{');
            p.starts_with(['q', 'd', 's', 'v', 'b', 'h'])
                && p[1..].starts_with(|c: char| c.is_ascii_digit())
        }
    });
    let outside = [
        "mrs", "mrc", "mrrc", "svc", "syscall", "int", "cpuid", "rdtsc", "rdtscp", "rdrand",
        "rdseed", "xgetbv", "rdpmc", "hvc", "smc",
    ]
    .contains(&name);
    let stacked = if arch.is_x86() {
        matches!(
            name,
            "push" | "pop" | "leave" | "pushfq" | "popfq" | "pushfd" | "popfd"
        )
    } else {
        ["push", "pop", "ldm", "stm", "vpush", "vpop"]
            .iter()
            .any(|m| name.starts_with(m))
    };
    let no_access = matches!(name, "lea" | "adr" | "adrp" | "nop") || name.starts_with("prfm");
    let memory = stacked || (!no_access && ins.operands.contains('['));

    let mut address = Vec::new();
    if memory {
        for inside in ins.operands.split('[').skip(1) {
            let inside = inside.split(']').next().unwrap_or("");
            for name in words(arch, inside) {
                push_new(&mut address, name);
            }
        }
        if stacked {
            match name {
                "leave" => push_new(&mut address, "rbp".to_string()),
                _ if name.starts_with("ldm") || name.starts_with("stm") => {
                    for base in parts.first().into_iter().flat_map(|p| words(arch, p)) {
                        push_new(&mut address, base);
                    }
                }
                _ => push_new(&mut address, stack_pointer(arch).to_string()),
            }
        }
    }

    let mut written = destinations(arch, ins, &parts);
    for name in &ins.writes {
        push_new(&mut written, name.clone());
    }
    // A base that is moved on: `[x0, #8]!`, `[x0], #8`, `ldm r0!`, a push.
    let writeback = ins.operands.contains('!') || ins.operands.contains("], ");
    let moved: Vec<String> = address
        .iter()
        .filter(|&base| {
            writeback || (stacked && (base == stack_pointer(arch) || ins.writes.contains(base)))
        })
        .cloned()
        .collect();
    for base in &moved {
        push_new(&mut written, base.clone());
    }

    let mut data = Vec::new();
    let mentioned: Vec<String> = words(arch, &ins.operands).collect();
    for name in mentioned.iter().chain(&ins.reads) {
        let outside_brackets = ins.operands.split('[').enumerate().any(|(i, piece)| {
            let piece = match i {
                0 => piece,
                _ => piece.split_once(']').map_or("", |(_, rest)| rest),
            };
            words(arch, piece).any(|w| &w == name)
        });
        let implicit = ins.reads.contains(name);
        let used = if written.contains(name) {
            access(arch, ins, name).0 || implicit
        } else {
            true
        };
        // Its place in brackets is counted with the address.
        if used && (outside_brackets || !memory || !address.contains(name)) {
            push_new(&mut data, name.clone());
        }
    }
    // `xor ecx, ecx` is zero whatever the register held.
    if matches!(name, "xor" | "sub" | "eor" | "subs" | "eors") {
        let zeroed = match parts.as_slice() {
            [to, from] if to == from && arch.is_x86() => register(arch, to),
            [_, a, b] if a == b => register(arch, a),
            _ => None,
        };
        if let Some(zeroed) = zeroed {
            data.retain(|n| *n != zeroed);
        }
    }
    // The stack pointer of a push says where, not what.
    if stacked {
        let sp = stack_pointer(arch);
        data.retain(|n| n != sp);
    }
    Uses {
        data,
        address,
        written,
        moved,
        memory,
        opaque: vector || outside,
    }
}

fn reads_flags(ins: &Ins) -> bool {
    let name = ins.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
    ins.predicate.is_some()
        || matches!(ins.kind, Kind::Select(_))
        || [
            "ccmp", "ccmn", "adc", "adcs", "sbc", "sbcs", "ngc", "ngcs", "rrx", "rrxs", "rsc",
            "rscs", "rcl", "rcr", "sbb", "adcx", "adox", "pushfq", "pushfd", "lahf",
        ]
        .contains(&name)
}

/// One function being walked.
struct Walk<'a, 'f> {
    file: &'a mut File<'f>,
    machine: &'a mut Machine,
    function: &'a Function,
    /// Where the emulated stack begins for the function.
    origin: u64,
    /// Globals not to be relied on.
    barred: &'a BTreeSet<u64>,
    touched: &'a mut Touched,
    /// Width of each global read, by address.
    seen: &'a mut BTreeMap<u64, u64>,
    /// What each instruction names, read once: by address.
    uses: HashMap<u64, Rc<Uses>>,
}

/// What a run of one instruction gave.
struct Ran {
    after: BTreeMap<String, u64>,
    flags: u64,
    reads: Vec<(u64, usize)>,
    writes: Vec<(u64, usize, u64)>,
    pc: u64,
}

impl Walk<'_, '_> {
    fn bits(&self, known: Known) -> u64 {
        match known {
            Known::Number(n) | Known::Placed(n) => n,
            Known::Frame(at) => self.origin.wrapping_add(at as u64),
        }
    }

    fn frame_position(&self, value: u64) -> Option<i64> {
        let at = value.wrapping_sub(self.origin) as i64;
        (at.unsigned_abs() < FRAME).then_some(at)
    }

    /// Run the instruction with what is known in the registers it names, and
    /// `filler` in the others.
    fn run(&mut self, ins: &Ins, names: &[String], state: &State, filler: u64) -> Option<Ran> {
        let arch = self.function.arch;
        for name in names {
            let value = state
                .registers
                .get(name)
                .map_or(filler, |v| self.bits(v.known));
            self.machine
                .set_register(register_id(arch, name)?, value)
                .ok()?;
        }
        let flags = self.machine.flags();
        let mask = flag_bits(arch);
        let bits = state.flags.as_ref().map_or(filler & mask, |(f, _)| *f);
        self.machine.set_flags(flags & !mask | bits).ok()?;
        // What the stack holds, for a load from it.
        let loads = ins.operands.contains('[') || ins.mnemonic.starts_with("pop");
        let loads = loads || ins.mnemonic.starts_with("ldm") || ins.mnemonic == "leave";
        for (&at, (size, value)) in state.slots.iter().filter(|_| loads) {
            if let Some(value) = value {
                let bytes = self.bits(value.known).to_le_bytes();
                let address = self.origin.wrapping_add(at as u64);
                self.machine.poke(address, &bytes[..(*size).min(8)]).ok()?;
            }
        }
        let straight = matches!(ins.kind, Kind::Other | Kind::Select(_));
        let alone = self
            .machine
            .alone(ins.address, straight.then(|| ins.next()))?;
        let mut after = BTreeMap::new();
        for name in names {
            after.insert(
                name.clone(),
                self.machine.get_register(register_id(arch, name)?),
            );
        }
        Some(Ran {
            after,
            flags: self.machine.flags() & mask,
            reads: alone.reads,
            writes: alone.writes,
            pc: alone.pc,
        })
    }

    /// An address goes where it cannot be followed.
    fn lose(&mut self, state: &mut State, place: Place, site: u64) {
        match place {
            Place::Image(at) => {
                self.touched.escapes.entry(at).or_insert(site);
            }
            Place::Stack(at) => {
                if state.taken.is_none_or(|taken| at < taken) {
                    state.taken = Some(at);
                    // What those slots point at can now be had by anyone.
                    let held: Vec<Place> = state
                        .may
                        .iter()
                        .filter(|(holder, _)| matches!(holder, Holder::Slot(s) if *s >= at))
                        .flat_map(|(_, places)| places.iter().copied())
                        .collect();
                    state
                        .may
                        .retain(|holder, _| !matches!(holder, Holder::Slot(s) if *s >= at));
                    for place in held {
                        self.lose(state, place, site);
                    }
                }
            }
        }
    }

    fn lose_holder(&mut self, state: &mut State, holder: &Holder, site: u64) {
        for place in state.may.get(holder).cloned().unwrap_or_default() {
            self.lose(state, place, site);
        }
    }

    fn lose_everything(&mut self, state: &mut State, site: u64) {
        let holders: Vec<Holder> = state.may.keys().cloned().collect();
        for holder in holders {
            self.lose_holder(state, &holder, site);
        }
    }

    /// Note that `holder` may hold pointers to `places`. Where that cannot be
    /// kept track of (too many of them, or a slot whose position others know),
    /// they are given up as known to anyone.
    fn hold(&mut self, state: &mut State, holder: Holder, places: BTreeSet<Place>, site: u64) {
        let taken = matches!(holder, Holder::Slot(at) if state.taken.is_some_and(|t| at >= t));
        if places.is_empty() {
            state.may.remove(&holder);
        } else if places.len() > MOST_PLACES || taken {
            state.may.remove(&holder);
            for place in places {
                self.lose(state, place, site);
            }
        } else {
            state.may.insert(holder, places);
        }
    }

    fn call(&mut self, state: &mut State, ins: &Ins, target: Option<u64>) {
        let arch = self.function.arch;
        let site = ins.address;
        let mask = self.file.argument_reads(target, arch, 3);
        for (i, name) in arguments(arch).iter().enumerate() {
            if mask & (1 << i) != 0 {
                self.lose_holder(state, &Holder::Register((*name).to_string()), site);
            }
        }
        // Arguments on the stack: all of them on i386, and past the registers
        // for a callee that reads every one of those.
        let every = (1u16 << arguments(arch).len().min(8)) - 1;
        let stacked =
            arch == Arch::X86 || (target.is_some() && mask != u16::MAX && mask & every == every);
        if stacked {
            let slots: Vec<Holder> = state
                .may
                .keys()
                .filter(|h| matches!(h, Holder::Slot(at) if !state.locals.contains(at)))
                .cloned()
                .collect();
            for slot in slots {
                self.lose_holder(state, &slot, site);
            }
        }
        for name in clobbered(arch) {
            state.registers.remove(*name);
            state.may.remove(&Holder::Register((*name).to_string()));
        }
        state.flags = None;
        if let Some(taken) = state.taken {
            for (_, (_, value)) in state.slots.range_mut(taken..) {
                *value = None;
            }
        }
        // An i386 thunk gives its caller the address it was called from.
        if arch == Arch::X86 {
            if let Some(name) = target.and_then(|to| self.thunk_register(to)) {
                let known = Known::Placed(ins.next());
                state.registers.insert(name.clone(), Value::of(known));
                state.may.insert(
                    Holder::Register(name),
                    BTreeSet::from([Place::Image(ins.next())]),
                );
            }
        }
    }

    fn push_address(&mut self, state: &mut State, address: u64) {
        let sp = stack_pointer(self.function.arch);
        let width = self.file.width as i64;
        let Some(Known::Frame(at)) = state.registers.get(sp).map(|v| v.known) else {
            state.registers.remove(sp);
            return;
        };
        let at = at - width;
        state
            .registers
            .insert(sp.to_string(), Value::of(Known::Frame(at)));
        state.slots.insert(
            at,
            (width as usize, Some(Value::of(Known::Placed(address)))),
        );
        state
            .may
            .insert(Holder::Slot(at), BTreeSet::from([Place::Image(address)]));
    }

    /// The register `mov reg, [esp] ; ret` at `target` fills.
    fn thunk_register(&self, target: u64) -> Option<String> {
        const BY_NUMBER: [&str; 8] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];
        let code = self.file.image.read(target, 4)?;
        (code[0] == 0x8b && code[2] == 0x24 && code[3] == 0xc3 && code[1] & 0xc7 == 0x04)
            .then(|| BY_NUMBER[usize::from(code[1] >> 3 & 7)].to_string())
    }

    /// Do one instruction. Jumps within the function change nothing here.
    /// Where an indexed access may start: the instruction run with its unknown
    /// registers at zero, which leaves base and displacement, and again with
    /// each at the pointer it may hold.
    fn reachable(
        &mut self,
        state: &State,
        ins: &Ins,
        unknown: &[String],
        names: &[String],
    ) -> BTreeSet<u64> {
        let arch = self.function.arch;
        let mut zeroed = state.clone();
        for name in unknown {
            if !zeroed.registers.contains_key(name) {
                zeroed
                    .registers
                    .insert(name.clone(), Value::of(Known::Number(0)));
            }
        }
        let mut tries = vec![zeroed.clone()];
        for name in unknown {
            if state.registers.contains_key(name) {
                continue;
            }
            let held = state.may.get(&Holder::Register(name.clone()));
            for place in held.into_iter().flatten() {
                if let Place::Image(at) = *place {
                    let mut with = zeroed.clone();
                    with.registers
                        .insert(name.clone(), Value::of(Known::Placed(at)));
                    tries.push(with);
                }
            }
        }
        let mut found = BTreeSet::new();
        for state in &tries {
            // Only addresses are wanted, so the value stored does not matter.
            let mut run = names.to_vec();
            run.retain(|n| register_id(arch, n).is_some());
            if let Some(ran) = self.run(ins, &run, state, 0) {
                found.extend(ran.reads.iter().map(|&(at, _)| at));
                found.extend(ran.writes.iter().map(|&(at, _, _)| at));
                // `lea` reaches nothing: its result is the address.
                if ins.mnemonic == "lea" {
                    found.extend(ran.after.values().copied());
                }
            }
        }
        found
    }

    /// A write through an address that is only partly known: whatever starts
    /// there is given up.
    fn lose_reachable(
        &mut self,
        state: &mut State,
        ins: &Ins,
        unknown: &[String],
        names: &[String],
        site: u64,
    ) {
        for address in self.reachable(state, ins, unknown, names) {
            if self.file.is_writable(address, 1) {
                self.lose(state, Place::Image(address), site);
            }
        }
    }

    fn step(&mut self, state: &mut State, ins: &Ins) {
        let arch = self.function.arch;
        let site = ins.address;
        match ins.kind {
            // `call next ; pop reg` asks for the address.
            Kind::Call(Some(to)) if arch.is_x86() && to == ins.next() => {
                return self.push_address(state, to);
            }
            Kind::Call(target) => return self.call(state, ins, target),
            Kind::Return => {
                for name in returned(arch) {
                    self.lose_holder(state, &Holder::Register((*name).to_string()), site);
                }
                return;
            }
            // A jump out is a call that does not come back.
            Kind::Jump(Some(to)) if !self.function.contains(to) && ins.predicate.is_none() => {
                return self.call(state, ins, Some(to));
            }
            // A conditional one hands the pointers over, and what follows it
            // runs with the registers and flags as they were.
            Kind::Jump(Some(to)) | Kind::Test { target: to } if !self.function.contains(to) => {
                return self.call(&mut state.clone(), ins, Some(to));
            }
            Kind::Jump(Some(_)) | Kind::Test { .. } | Kind::It | Kind::Trap => return,
            Kind::Jump(None) => {
                let b = self.function.block_at(site);
                if b.is_none_or(|b| self.function.blocks[b].succ.is_empty()) {
                    self.lose_everything(state, site);
                }
                return;
            }
            Kind::Other | Kind::Select(_) => {}
        }

        // The kernel may write through any pointer it is handed.
        if system_call(ins) {
            let sp = Holder::Register(stack_pointer(arch).to_string());
            let holders: Vec<Holder> = state
                .may
                .keys()
                .filter(|h| matches!(h, Holder::Register(_)) && **h != sp)
                .cloned()
                .collect();
            for holder in holders {
                self.lose_holder(state, &holder, site);
            }
        }
        // `dc zva` clears the memory its register points at.
        if arch == Arch::A64 && ins.mnemonic == "dc" {
            for name in words(arch, &ins.operands) {
                self.lose_holder(state, &Holder::Register(name), site);
            }
        }

        // A predicated instruction that may or may not happen.
        let mut maybe = false;
        if let Some(cond) = ins.predicate {
            match &state.flags {
                Some((flags, _)) if !cond.holds(arch, *flags) => return,
                Some(_) => {}
                None => maybe = true,
            }
        }

        let uses = Rc::clone(
            self.uses
                .entry(ins.address)
                .or_insert_with(|| Rc::new(uses(arch, ins))),
        );
        let mut names = uses.data.clone();
        for name in uses.address.iter().chain(&uses.written) {
            push_new(&mut names, name.clone());
        }
        let data_known = uses.data.iter().all(|n| state.registers.contains_key(n))
            && (!reads_flags(ins) || state.flags.is_some());
        let address_known = uses.address.iter().all(|n| state.registers.contains_key(n));

        // Run it when that can say something: the result, or where it writes.
        let ran = if uses.opaque {
            (uses.memory && address_known)
                .then(|| self.run(ins, &names, state, 0x5a5a_5a5a_5a5a_5a50))
                .flatten()
        } else if (uses.memory && address_known) || (!uses.memory && data_known) {
            self.run(ins, &names, state, 0x5a5a_5a5a_5a5a_5a50)
        } else {
            None
        };

        // Where memory is read, what is there.
        let mut fixed = data_known && !maybe && !uses.opaque && ran.is_some();
        let mut from: BTreeSet<u64> = BTreeSet::new();
        let mut loaded_places: BTreeSet<Place> = BTreeSet::new();
        let mut loaded_placed = false;
        for name in &uses.data {
            if let Some(value) = state.registers.get(name) {
                from.extend(&value.from);
            }
        }
        if reads_flags(ins) {
            if let Some((_, also)) = &state.flags {
                from.extend(also);
            }
        }
        if let Some(ran) = &ran {
            for &(address, size) in &ran.reads {
                if let Some(at) = self.frame_position(address) {
                    loaded_places.extend(
                        state
                            .may
                            .get(&Holder::Slot(at))
                            .into_iter()
                            .flatten()
                            .copied(),
                    );
                    let held = state
                        .slots
                        .get(&at)
                        .filter(|_| state.taken.is_none_or(|taken| at < taken));
                    match held {
                        Some((width, Some(value))) if *width >= size => {
                            from.extend(&value.from);
                            loaded_placed |= value.known.place().is_some();
                            // Part of an address is nobody's value.
                            fixed &=
                                value.known.place().is_none() || size as u64 == self.file.width;
                        }
                        _ => fixed = false,
                    }
                    continue;
                }
                match self.file.fixed(address, size, self.barred) {
                    Some((writable, placed)) => {
                        if writable {
                            from.insert(address);
                            let width = self.seen.entry(address).or_default();
                            *width = (*width).max(size as u64);
                        }
                        if placed {
                            loaded_placed = true;
                            if let Some(word) = self.file.image.read(address, size) {
                                let mut held = [0; 8];
                                held[..size.min(8)].copy_from_slice(&word[..size.min(8)]);
                                loaded_places.insert(Place::Image(u64::from_le_bytes(held)));
                            }
                        }
                    }
                    None => fixed = false,
                }
            }
        }
        // A second run with other fillers catches an input that was missed.
        // Where everything named was known, there is nothing to fill.
        let filled = !names.iter().all(|n| state.registers.contains_key(n));
        if fixed && (filled || state.flags.is_none()) {
            let again = self.run(ins, &names, state, 0xa5a5_a5a5_a5a5_a5a0);
            let first = ran.as_ref();
            fixed = again.zip(first).is_some_and(|(again, first)| {
                uses.written
                    .iter()
                    .all(|n| again.after.get(n) == first.after.get(n))
                    && (!ins.sets_flags || again.flags == first.flags)
            });
        }

        let pc_relative = !uses.memory
            && (matches!(ins.mnemonic.as_str(), "adr" | "adr.w" | "adrp")
                || ins.operands.contains("rip")
                || ins.operands.split(", ").any(|p| p == "pc"));
        let inputs: Vec<Known> = uses
            .data
            .iter()
            .filter_map(|n| state.registers.get(n).map(|v| v.known))
            .collect();
        let addresses = inputs.iter().filter(|k| k.place().is_some()).count();
        let name = ins.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        let moves = matches!(name, "mov" | "movs" | "movabs") && inputs.len() == 1;
        let adds = matches!(
            name,
            "add" | "adds" | "addw" | "sub" | "subs" | "subw" | "lea" | "and" | "bic"
        );

        // Where it may write, or what it hands out by writing.
        if uses.memory {
            let writes = ran.as_ref().map(|r| r.writes.clone()).unwrap_or_default();
            let reading = only_reads(arch, ins);
            let missed = !reading && writes.is_empty();
            if !address_known || missed {
                // Through a pointer that is not known: whatever it may be.
                for base in &uses.address {
                    self.lose_holder(state, &Holder::Register(base.clone()), site);
                }
            }
            if !reading {
                // What it reads it may write, even where the emulator did not.
                for &(address, size) in ran.iter().flat_map(|r| &r.reads) {
                    match self.frame_position(address) {
                        Some(at) => {
                            let end = at + size as i64;
                            state
                                .slots
                                .retain(|&s, (width, _)| s + *width as i64 <= at || s >= end);
                        }
                        None => {
                            self.touched
                                .writes
                                .entry((address, size as u64))
                                .or_insert(site);
                        }
                    }
                }
                if !address_known {
                    self.lose_reachable(state, ins, &uses.address, &names, site);
                }
                match rip_target(ins) {
                    Some(Some(target)) if ran.is_none() => {
                        self.lose(state, Place::Image(target), site);
                    }
                    _ => {}
                }
            }
            let sources: Vec<&String> = uses.data.iter().collect();
            for (i, &(address, size, value)) in writes.iter().enumerate() {
                let source = sources
                    .iter()
                    .find(|n| {
                        state.registers.get(**n).is_some_and(|v| {
                            v.known.place().is_some() && self.bits(v.known) == value
                        })
                    })
                    .or_else(|| sources.get(i))
                    .or_else(|| sources.last());
                let holder = source.map(|n| Holder::Register((*n).clone()));
                let places = holder
                    .as_ref()
                    .and_then(|h| state.may.get(h))
                    .cloned()
                    .unwrap_or_default();
                if let Some(at) = self.frame_position(address) {
                    // What was there, in part or whole, is gone.
                    let end = at + size as i64;
                    state
                        .slots
                        .retain(|&s, (width, _)| s + *width as i64 <= at || s >= end);
                    let stored = source
                        .and_then(|n| state.registers.get(*n))
                        .filter(|_| data_known && !maybe && !uses.opaque)
                        .map(|v| Value {
                            known: match v.known {
                                Known::Number(_) => Known::Number(value),
                                kept => kept,
                            },
                            from: from.clone(),
                        });
                    let stored = stored.or_else(|| {
                        // A number the instruction itself holds.
                        (sources.is_empty() && !uses.opaque && !maybe)
                            .then(|| Value::of(Known::Number(value)))
                    });
                    state.slots.insert(at, (size, stored));
                    if arch.is_x86() && uses.address.iter().any(|r| r == "rbp") {
                        state.locals.insert(at);
                    } else {
                        state.locals.remove(&at);
                    }
                    let mut held = places;
                    if maybe {
                        held.extend(
                            state
                                .may
                                .get(&Holder::Slot(at))
                                .into_iter()
                                .flatten()
                                .copied(),
                        );
                    }
                    self.hold(state, Holder::Slot(at), held, site);
                } else {
                    self.touched
                        .writes
                        .entry((address, size as u64))
                        .or_insert(site);
                    for place in places {
                        self.lose(state, place, site);
                    }
                }
            }
            if ran.is_none() && !reading {
                for source in &uses.data {
                    self.lose_holder(state, &Holder::Register(source.clone()), site);
                }
            }
        }

        // What each written register holds now, and may point at.
        let mut results: Vec<(String, Option<Value>, BTreeSet<Place>)> = Vec::new();
        let from_places: BTreeSet<Place> = uses
            .data
            .iter()
            .flat_map(|n| {
                state
                    .may
                    .get(&Holder::Register(n.clone()))
                    .into_iter()
                    .flatten()
                    .copied()
            })
            .collect();
        let mut followed = false;
        for written in &uses.written {
            let moved_base = uses.moved.contains(written);
            let result = ran.as_ref().and_then(|r| r.after.get(written)).copied();
            let kind = |result: u64| -> Option<Known> {
                if moved_base {
                    let base = state.registers.get(written)?.known;
                    return Some(match base {
                        Known::Frame(_) => Known::Frame(self.frame_position(result)?),
                        Known::Placed(_) => Known::Placed(result),
                        Known::Number(_) => Known::Number(result),
                    });
                }
                if uses.memory {
                    // What was read; an address when an address was read.
                    if !loaded_placed {
                        return Some(Known::Number(result));
                    }
                    return Some(match self.frame_position(result) {
                        Some(at) => Known::Frame(at),
                        None => Known::Placed(result),
                    });
                }
                if pc_relative {
                    return Some(Known::Placed(result));
                }
                if addresses == 0 {
                    return Some(Known::Number(result));
                }
                if let Some(at) = self.frame_position(result) {
                    return (moves || adds || name == "mvn").then_some(Known::Frame(at));
                }
                let first_is_address = inputs.first().is_some_and(|k| k.place().is_some());
                if moves {
                    return Some(Known::Placed(result));
                }
                if name.starts_with("add") || name == "lea" {
                    return (addresses == 1).then_some(Known::Placed(result));
                }
                if name.starts_with("sub") {
                    return match addresses {
                        1 if first_is_address => Some(Known::Placed(result)),
                        2 => Some(Known::Number(result)),
                        _ => None,
                    };
                }
                None
            };
            let usable = if moved_base {
                address_known && !maybe
            } else {
                fixed
            };
            let value = result.filter(|_| usable).and_then(kind).map(|known| Value {
                known,
                from: if moved_base {
                    state.registers[written].from.clone()
                } else {
                    from.clone()
                },
            });
            let mut places = BTreeSet::new();
            match &value {
                Some(value) => {
                    places.extend(value.known.place());
                    followed |= value.known.place().is_some();
                }
                None => {
                    // What it may point at when its value is not fixed.
                    if uses.memory {
                        places.extend(&loaded_places);
                    } else if name == "lea" && !data_known {
                        // An indexed address: its base is what may be reached.
                        for at in self.reachable(state, ins, &uses.data, &names) {
                            match self.frame_position(at) {
                                Some(at) => places.insert(Place::Stack(at)),
                                None => places.insert(Place::Image(at)),
                            };
                        }
                        followed |= !places.is_empty();
                    } else if moves || matches!(ins.kind, Kind::Select(_)) {
                        places.extend(&from_places);
                        followed = true;
                    } else if adds && from_places.len() == 1 {
                        let step = ins.operands.rsplit('#').next().and_then(number);
                        let constant = step.filter(|_| ins.operands.contains('#'));
                        if let (Some(step), Some(&place)) = (constant, from_places.iter().next()) {
                            let step = if name.starts_with("sub") { -step } else { step };
                            places.insert(match place {
                                Place::Image(at) => Place::Image(at.wrapping_add(step as u64)),
                                Place::Stack(at) => Place::Stack(at.wrapping_add(step)),
                            });
                            followed = true;
                        }
                    }
                }
            }
            if maybe {
                places.extend(
                    state
                        .may
                        .get(&Holder::Register(written.clone()))
                        .into_iter()
                        .flatten()
                        .copied(),
                );
            }
            results.push((written.clone(), value, places));
        }

        // An address that went into arithmetic and did not come out as one.
        let compares = ["cmp", "cmn", "tst", "teq", "test", "ccmp", "ccmn", "bt"]
            .iter()
            .any(|m| name.starts_with(m));
        if !uses.memory && !compares && !followed && !from_places.is_empty() {
            // The difference of two addresses says nothing about where.
            let difference = fixed && name.starts_with("sub") && addresses == 2;
            if !difference {
                for &place in &from_places {
                    self.lose(state, place, site);
                }
            }
        }
        if !uses.memory && uses.opaque {
            for &place in &from_places {
                self.lose(state, place, site);
            }
        }

        // The stack pointer moving by a known step keeps the slots where they
        // are; anywhere else loses track of them.
        let sp = stack_pointer(arch);
        for (written, value, places) in results {
            if written == sp && value.is_none() {
                let held: Vec<Holder> = state
                    .may
                    .keys()
                    .filter(|h| matches!(h, Holder::Slot(_)))
                    .cloned()
                    .collect();
                for slot in held {
                    self.lose_holder(state, &slot, site);
                }
                state.slots.clear();
            }
            match value {
                Some(value) => {
                    state.registers.insert(written.clone(), value);
                }
                None => {
                    state.registers.remove(&written);
                }
            }
            self.hold(state, Holder::Register(written), places, site);
        }

        if ins.sets_flags {
            let compared_addresses = addresses == 0 || (addresses == 2 && inputs.len() == 2);
            state.flags = ran
                .as_ref()
                .filter(|_| fixed && compared_addresses)
                .map(|r| (r.flags, from));
        }
    }

    /// Which way the branch at the end of a block goes, when that is fixed:
    /// `(taken, the globals that decide it)`.
    fn way(&mut self, state: &State, ins: &Ins) -> Option<(bool, BTreeSet<u64>)> {
        let arch = self.function.arch;
        match ins.kind {
            Kind::Jump(Some(_)) => {
                let cond: Cond = ins.predicate?;
                let (flags, from) = state.flags.as_ref()?;
                Some((cond.holds(arch, *flags), from.clone()))
            }
            Kind::Test { target } => {
                let name = if arch.is_x86() {
                    "rcx".to_string()
                } else {
                    register(arch, ins.parts().first()?)?
                };
                let value = state.registers.get(&name)?;
                if value.known.place().is_some() {
                    return None;
                }
                let from = value.from.clone();
                let ran = self.run(ins, std::slice::from_ref(&name), state, 0)?;
                Some((ran.pc == target, from))
            }
            _ => None,
        }
    }

    /// Walk the function to a fixed point: what is known where each block is
    /// entered and left. With `prune`, a branch that goes one way is only
    /// followed that way; without, every block is walked, reached or not.
    fn flow(&mut self, prune: bool) -> Option<Vec<Option<State>>> {
        let function = self.function;
        let count = function.blocks.len();
        let order = order(function);
        let mut rank = vec![0; count];
        for (i, &block) in order.iter().enumerate() {
            rank[block] = i;
        }
        let mut start = State::default();
        let sp = stack_pointer(function.arch).to_string();
        start
            .registers
            .insert(sp.clone(), Value::of(Known::Frame(0)));
        start
            .may
            .insert(Holder::Register(sp), BTreeSet::from([Place::Stack(0)]));
        let mut entries: Vec<Option<State>> = vec![None; count];
        let mut exits: Vec<Option<State>> = vec![None; count];
        entries[0] = Some(start);
        // Blocks waiting, the earliest in the order first.
        let mut queue = BTreeSet::from([rank[0]]);
        let mut walked = 0;
        let mut next_loose = 0;
        // The blocks reached from the start, once they are all known.
        let mut reached: Vec<bool> = Vec::new();
        loop {
            let Some(first) = queue.pop_first() else {
                if prune {
                    break;
                }
                // Blocks nothing leads to still hold code that may write.
                // What they do not know must not be carried into the others.
                if reached.is_empty() {
                    reached = entries.iter().map(Option::is_some).collect();
                }
                while next_loose < count && entries[next_loose].is_some() {
                    next_loose += 1;
                }
                if next_loose == count {
                    break;
                }
                entries[next_loose] = Some(State::default());
                queue.insert(rank[next_loose]);
                continue;
            };
            let block = order[first];
            walked += 1;
            if walked > count.saturating_mul(ROUNDS) + 1000 || crate::request::stopped() {
                return None;
            }
            let Some(mut state) = entries[block].clone() else {
                continue;
            };
            for ins in function.instructions(block) {
                self.step(&mut state, ins);
            }
            let range = &function.blocks[block];
            let last = &function.code[range.ins.end - 1];
            let mut succ = range.succ.clone();
            if prune && succ.len() == 2 {
                if let Some((taken, from)) = self.way(&state, last) {
                    let target = match last.kind {
                        Kind::Jump(Some(to)) => Some(to),
                        Kind::Test { target } => Some(target),
                        _ => None,
                    };
                    // Only tests of data are folded, so only they are pruned.
                    if !from.is_empty() {
                        succ.retain(|&s| (Some(function.blocks[s].start) == target) == taken);
                    }
                }
            }
            for s in succ {
                if reached.get(s) == Some(&true) && !reached[block] {
                    continue;
                }
                let merged = match &entries[s] {
                    None => state.clone(),
                    Some(old) => old.meet(&state),
                };
                if entries[s].as_ref() != Some(&merged) {
                    entries[s] = Some(merged);
                    queue.insert(rank[s]);
                }
            }
            exits[block] = Some(state);
        }
        Some(exits)
    }

    /// The branches of the function that go one way because of data.
    fn branches(&mut self) -> Option<Vec<(u64, bool, BTreeSet<u64>)>> {
        let exits = self.flow(true)?;
        let function = self.function;
        let mut found = Vec::new();
        for (b, exit) in exits.iter().enumerate() {
            // A branch changes nothing, so what is left is what it decides by.
            let Some(state) = exit else {
                continue;
            };
            let last = &function.code[function.blocks[b].ins.end - 1];
            let target = match last.kind {
                Kind::Jump(Some(to)) => to,
                Kind::Test { target } => target,
                _ => continue,
            };
            if target == last.next() {
                continue;
            }
            if let Some((taken, from)) = self.way(state, last) {
                if !from.is_empty() {
                    found.push((last.address, taken, from));
                }
            }
        }
        Some(found)
    }
}

/// The blocks in reverse postorder from the start, the unreached ones after.
fn order(function: &Function) -> Vec<usize> {
    let count = function.blocks.len();
    let mut seen = vec![false; count];
    let mut post = Vec::with_capacity(count);
    let mut order = Vec::with_capacity(count);
    for root in 0..count {
        if seen[root] {
            continue;
        }
        seen[root] = true;
        let mut stack = vec![(root, 0)];
        while let Some((block, next)) = stack.pop() {
            match function.blocks[block].succ.get(next) {
                Some(&s) => {
                    stack.push((block, next + 1));
                    if !seen[s] {
                        seen[s] = true;
                        stack.push((s, 0));
                    }
                }
                None => post.push(block),
            }
        }
        order.extend(post.drain(..).rev());
    }
    order
}

fn number(text: &str) -> Option<i64> {
    let text = text.trim().trim_end_matches([']', '!']);
    let (sign, text) = match text.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, text),
    };
    let value = match text.strip_prefix("0x") {
        Some(hex) => i64::from_str_radix(hex, 16).ok()?,
        None => text.parse().ok()?,
    };
    value.checked_mul(sign)
}

/// The emulators of one file, one for each instruction set.
struct Machines(Vec<(Arch, Machine)>);

impl Machines {
    fn get(&mut self, arch: Arch, image: &Image) -> Result<&mut Machine, String> {
        if let Some(at) = self.0.iter().position(|(a, _)| *a == arch) {
            return Ok(&mut self.0[at].1);
        }
        let mut machine = Machine::new(arch, image)?;
        machine.watch_reads()?;
        self.0.push((arch, machine));
        let last = self.0.len() - 1;
        Ok(&mut self.0[last].1)
    }
}

/// Whether an instruction that reaches memory only reads it. Everything else is
/// taken to write there, whether or not the emulator saw it do so: an atomic it
/// cannot run, a compare-and-swap that did not match, a store it refused.
fn only_reads(arch: Arch, ins: &Ins) -> bool {
    let name = ins.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
    let starts = |names: &[&str]| names.iter().any(|n| name.starts_with(n));
    match arch {
        Arch::X64 | Arch::X86 => {
            if starts(&["rep", "stos"]) || ins.operands.matches('[').count() > 1 {
                return false;
            }
            // The destination is the first operand.
            let first = ins.operands.split(", ").next().unwrap_or("");
            !first.contains('[')
                || [
                    "cmp", "test", "bt", "push", "call", "jmp", "div", "idiv", "mul", "imul",
                    "fld", "fild", "fcom", "fcomp", "comiss", "comisd", "ucomiss", "ucomisd",
                    "nop",
                ]
                .contains(&name)
        }
        // `ldadd`, `ldclr`, `ldset` and their like change what they load.
        Arch::A64 => starts(&[
            "ldr", "ldur", "ldp", "ldnp", "ldar", "ldax", "ldxr", "ldxp", "ldtr", "ldap", "ld1",
            "ld2", "ld3", "ld4", "prf",
        ]),
        Arch::A32 | Arch::Thumb => starts(&["ld", "vld", "pop", "vpop", "pld", "tbb", "tbh"]),
    }
}

/// The address of an x86-64 operand relative to the next instruction: `None`
/// for none, `Some(None)` for one that cannot be read.
fn rip_target(ins: &Ins) -> Option<Option<u64>> {
    let (_, after) = ins.operands.split_once("[rip")?;
    let inside = after.split(']').next()?.trim();
    Some(if inside.is_empty() {
        Some(ins.next())
    } else if let Some(step) = inside.strip_prefix('+') {
        number(step).map(|n| ins.next().wrapping_add(n as u64))
    } else {
        inside
            .strip_prefix('-')
            .and_then(number)
            .map(|n| ins.next().wrapping_sub(n as u64))
    })
}

fn system_call(ins: &Ins) -> bool {
    matches!(
        ins.mnemonic.as_str(),
        "svc" | "syscall" | "sysenter" | "int"
    )
}

/// Whether the code can name anything writable: it forms an address in a
/// writable segment, or of a slot the loader fills. Code that cannot neither
/// writes a global nor hands out its address, and reads none. Only AArch64 and
/// x86-64 say so in their instructions; the others are always walked.
fn touches_data(file: &File, function: &Function) -> bool {
    let near = |from: u64, length: u64| {
        let to = from.saturating_add(length);
        file.writable
            .iter()
            .any(|&(start, end)| from < end && start < to)
            || file
                .slots
                .range(from.saturating_sub(7)..to)
                .next()
                .is_some()
    };
    let hex = |text: &str| {
        let text = text.trim().trim_start_matches('#');
        u64::from_str_radix(text.strip_prefix("0x")?, 16).ok()
    };
    match function.arch {
        Arch::A64 => function.code.iter().any(|ins| {
            let target = ins.operands.split(", ").nth(1).and_then(hex);
            match (ins.mnemonic.as_str(), target) {
                ("adrp", Some(page)) => near(page, 0x2000),
                // `adr`, and a load from a constant beside the code.
                (m, Some(at)) if m == "adr" || m.starts_with("ldr") => near(at, 16),
                _ => false,
            }
        }),
        // An operand that cannot be read is taken to reach anything.
        Arch::X64 => function
            .code
            .iter()
            .any(|ins| rip_target(ins).is_some_and(|t| t.is_none_or(|at| near(at, 16)))),
        _ => true,
    }
}

/// Walk one function: fill `touched` from all of it, or return the branches
/// that data decides.
#[allow(clippy::too_many_arguments)]
fn walk<T>(
    file: &mut File,
    machines: &mut Machines,
    function: &Function,
    barred: &BTreeSet<u64>,
    touched: &mut Touched,
    seen: &mut BTreeMap<u64, u64>,
    then: impl FnOnce(&mut Walk) -> T,
) -> Result<T, String> {
    let machine = machines.get(function.arch, file.image)?;
    let origin = (machine.stack_top() - 0x8000) & !0xf;
    // One emulator at a time in the process.
    let _exclusive = crate::emulator::EMULATION_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut walk = Walk {
        file,
        machine,
        function,
        origin,
        barred,
        touched,
        seen,
        uses: HashMap::new(),
    };
    Ok(then(&mut walk))
}

/// The code of the file: its executable sections, which leave out the constants
/// some libraries keep in the same segment; without section headers, the
/// executable segments.
fn code_ranges(raw: &[u8]) -> Vec<(u64, u64)> {
    use object::{Object, ObjectSection, ObjectSegment, SectionFlags, SegmentFlags};
    let Ok(obj) = object::File::parse(raw) else {
        return Vec::new();
    };
    let range = |start: u64, size: u64| (start, start.saturating_add(size));
    let mut code: Vec<(u64, u64)> = obj
        .sections()
        .filter(|s| matches!(s.flags(), SectionFlags::Elf { sh_flags, .. } if sh_flags.0 & 4 != 0))
        .filter(|s| s.address() != 0 && s.size() != 0)
        .map(|s| range(s.address(), s.size()))
        .collect();
    if code.is_empty() {
        code = obj
            .segments()
            .filter(
                |s| matches!(s.flags(), SegmentFlags::Elf { p_flags, .. } if p_flags.0 & 1 != 0),
            )
            .map(|s| range(s.address(), s.size()))
            .collect();
    }
    code.sort_unstable();
    code
}

/// Every piece of code of the file: the functions with a known start, and
/// what lies between them.
fn pieces(file: &File) -> Vec<FunctionRange> {
    let ctx = file.ctx;
    let mut starts: BTreeMap<u64, (u64, bool)> = ctx
        .syms_map
        .iter()
        // A table kept beside the code is not a function.
        .filter(|(at, sym)| {
            **at != 0 && sym.size > 0 && !sym.sym.starts_with('$') && !file.objects.contains_key(at)
        })
        .map(|(at, sym)| (ctx.code_address(*at), (sym.size, sym.thumb)))
        .collect();
    for row in ctx.unwind_table() {
        if row.size > 0 {
            starts
                .entry(ctx.code_address(row.start))
                .or_insert((row.size, row.start & 1 != 0));
        }
    }
    let mut out = Vec::new();
    let mut add = |start: u64, size: u64, thumb: bool, name: Option<String>| {
        out.push(FunctionRange {
            name: name.unwrap_or_else(|| format!("sub_{start:08x}")),
            start,
            size,
            thumb,
        });
    };
    for (from, to) in code_ranges(&ctx.raw) {
        let mut covered = from;
        let inside: Vec<(u64, u64, bool)> = starts
            .range(from..to)
            .map(|(&start, &(size, thumb))| (start, size.min(to - start), thumb))
            .collect();
        // The last one, so that the rest of the segment is looked at too.
        for (start, size, thumb) in inside.into_iter().chain([(to, 0, false)]) {
            let mut gap = covered;
            while gap < start {
                let length = (start - gap).min(MAX_FUNCTION);
                // Nothing says which instruction set lies between functions.
                // Less than an instruction is filling.
                for thumb in [false, true] {
                    let unit = match (file.reader.machine, thumb) {
                        (40, true) => 2,
                        (40 | 183, false) => 4,
                        (_, false) => 1,
                        (_, true) => continue,
                    };
                    let from = gap.next_multiple_of(unit);
                    let size = (gap + length).saturating_sub(from) / unit * unit;
                    if size > 0 {
                        add(from, size, thumb, None);
                    }
                }
                gap += length;
            }
            if size > 0 {
                let name = ctx
                    .syms_map
                    .get(&start)
                    .map(|s| s.demangled.clone().unwrap_or_else(|| s.sym.clone()));
                // One too large to read whole is read in pieces.
                let mut at = start;
                while at < start + size {
                    let length = (start + size - at).min(MAX_FUNCTION);
                    add(at, length, thumb, name.clone());
                    at += length;
                }
                covered = covered.max(start + size);
            }
        }
    }
    out
}

/// Surveys of the images asked about last, by content and patch revision:
/// each one walks the whole library.
type Surveys = VecDeque<((u64, u64), Arc<Touched>)>;
static SURVEYS: LazyLock<Mutex<Surveys>> = LazyLock::new(Mutex::default);
const KEPT: usize = 2;

fn kept() -> std::sync::MutexGuard<'static, Surveys> {
    SURVEYS.lock().unwrap_or_else(|p| p.into_inner())
}

fn keep(key: (u64, u64), touched: Arc<Touched>) {
    let mut kept = kept();
    kept.retain(|(known, _)| *known != key);
    kept.push_front((key, touched));
    kept.truncate(KEPT);
}

/// The survey of the file as it is now, made the first time it is asked for.
fn surveyed(file: &mut File, machines: &mut Machines) -> Result<Arc<Touched>, String> {
    let key = (file.ctx.image_id(), file.ctx.revision());
    let found = kept()
        .iter()
        .find(|(known, _)| *known == key)
        .map(|(_, touched)| touched.clone());
    if let Some(touched) = found {
        return Ok(touched);
    }
    // A canceled one is not kept.
    let touched = Arc::new(survey(file, machines)?);
    keep(key, touched.clone());
    Ok(touched)
}

/// Every write and every address gone astray, in the whole file.
fn survey(file: &mut File, machines: &mut Machines) -> Result<Touched, String> {
    let mut touched = Touched::default();
    let pieces = pieces(file);
    let total = pieces.len();
    let barred = BTreeSet::new();
    let mut seen = BTreeMap::new();
    for (done, range) in pieces.into_iter().enumerate() {
        crate::request::check()?;
        if done % 64 == 0 {
            crate::request::progress(done as u64, total as u64, "looking for writes");
        }
        let thumb = file.reader.machine == 40 && range.thumb;
        // Zeros and other filling are not code, and neither is less than one
        // instruction.
        let least = match file.reader.machine {
            40 if thumb => 2,
            40 | 183 => 4,
            _ => 1,
        };
        if range.size < least
            || file
                .image
                .read(range.start, range.size as usize)
                .is_none_or(|bytes| bytes.iter().all(|&b| b == 0))
        {
            continue;
        }
        let whole = match file.reader.read(&range, thumb, super::TableMode::None) {
            Ok(loaded) if !touches_data(file, &loaded.function) => true,
            // Read again, now with the targets of its jump tables.
            Ok(_) => match file.reader.read(&range, thumb, super::TableMode::Full) {
                Ok(loaded) => walk(
                    file,
                    machines,
                    &loaded.function,
                    &barred,
                    &mut touched,
                    &mut seen,
                    |walk| walk.flow(false).is_some(),
                )?,
                Err(_) => false,
            },
            Err(_) => false,
        };
        crate::request::check()?;
        if !whole && touched.unread.is_none() {
            touched.unread = Some(format!(
                "{} at {:#x} could not be read through, so nothing is known to stay unwritten",
                range.name, range.start
            ));
        }
    }
    // A table of pointers to data can be followed by no one.
    let got: Vec<(u64, u64)> = got_sections(&file.ctx.raw);
    let is_got = |at: u64| got.iter().any(|&(from, to)| from <= at && at < to);
    let pointers: Vec<(u64, u64)> = relocated_data(file)
        .into_iter()
        .filter(|&(at, _)| !is_got(at))
        .collect();
    for (at, target) in pointers {
        if file.is_writable(target, 1) {
            touched.escapes.entry(target).or_insert(at);
        }
    }
    Ok(touched)
}

fn got_sections(raw: &[u8]) -> Vec<(u64, u64)> {
    use object::{Object, ObjectSection};
    let Ok(obj) = object::File::parse(raw) else {
        return Vec::new();
    };
    obj.sections()
        .filter(|s| matches!(s.name(), Ok(".got" | ".got.plt")))
        .map(|s| (s.address(), s.address().saturating_add(s.size())))
        .collect()
}

/// The pointers the loader writes into data, `(slot, what it points at)`,
/// without the entries of the global offset table that code loads.
fn relocated_data(file: &File) -> Vec<(u64, u64)> {
    let Ok(obj) = object::File::parse(&*file.ctx.raw) else {
        return Vec::new();
    };
    // `GLOB_DAT` and `JUMP_SLOT` are table entries, section headers or none.
    let table: &[u32] = match file.reader.machine {
        183 => &[1025, 1026],
        40 => &[21, 22],
        _ => &[6, 7],
    };
    crate::relocs::read(&obj)
        .entries
        .iter()
        .filter(|r| !table.contains(&r.r_type))
        .filter_map(|r| {
            let bytes = file.image.read(r.at, file.width as usize)?;
            let mut held = [0; 8];
            held[..bytes.len()].copy_from_slice(bytes);
            Some((r.at, u64::from_le_bytes(held)))
        })
        .collect()
}

/// A global that decides a branch.
#[derive(Debug, Clone)]
pub struct Global {
    pub address: u64,
    pub name: Option<String>,
    /// What it holds, the first eight bytes at most.
    pub value: u64,
}

/// A branch that goes the same way every time.
#[derive(Debug, Clone)]
pub struct Branch {
    pub address: u64,
    pub instruction: String,
    pub taken: bool,
    pub target: u64,
    pub reads: Vec<Global>,
    pub original: Vec<u8>,
    pub patched: Vec<u8>,
}

/// A branch that was left, and why.
#[derive(Debug, Clone)]
pub struct Left {
    pub address: u64,
    pub instruction: String,
    pub why: String,
}

pub struct Folding {
    pub name: String,
    pub start: u64,
    pub size: u64,
    pub branches: Vec<Branch>,
    pub left: Vec<Left>,
    /// Runs of the whole function that behaved the same once folded.
    pub runs_compared: usize,
}

fn text(ins: &Ins) -> String {
    format!("{} {}", ins.mnemonic, ins.operands)
        .trim_end()
        .to_string()
}

fn nops(arch: Arch, length: usize) -> Vec<u8> {
    let one: &[u8] = match arch {
        Arch::A64 => &[0x1f, 0x20, 0x03, 0xd5],
        Arch::A32 => &[0x00, 0xf0, 0x20, 0xe3],
        Arch::Thumb => &[0x00, 0xbf],
        Arch::X64 | Arch::X86 => &[0x90],
    };
    one.iter().copied().cycle().take(length).collect()
}

/// A Thumb instruction under an `it` cannot be rewritten on its own.
fn under_it(function: &Function, address: u64) -> bool {
    let Some(at) = function.index_of(address) else {
        return false;
    };
    function.code[at.saturating_sub(4)..at]
        .iter()
        .enumerate()
        .any(|(i, ins)| {
            let distance = at.min(4) - i;
            // `it`, `itt`, `ittt`, `itttt` cover one to four instructions.
            ins.kind == Kind::It && distance < ins.mnemonic.trim_end_matches(".n").len()
        })
}

fn patch_of(function: &Function, ins: &Ins, taken: bool) -> Result<Vec<u8>, String> {
    let arch = function.arch;
    if arch == Arch::Thumb && under_it(function, ins.address) {
        return Err("it is inside an `it` block".to_string());
    }
    let size = usize::from(ins.size);
    if !taken {
        return Ok(nops(arch, size));
    }
    let target = match ins.kind {
        Kind::Jump(Some(to)) => to,
        Kind::Test { target } => target,
        _ => return Err("it is not a jump to a known place".to_string()),
    };
    let mut bytes = jump(arch, None, ins.address, target, size)
        .ok_or("no unconditional jump fits in its place")?;
    bytes.extend(nops(arch, size - bytes.len()));
    Ok(bytes)
}

/// The branches of the function at `address` that data nothing writes decides,
/// with the patches that fold them, proven on a copy.
pub fn plan(ctx: &ElfContext, address: u64) -> Result<Folding, String> {
    let image = Image::load(&ctx.raw)?;
    let mut file = File::new(ctx, &image)?;
    let loaded: Loaded = super::load(ctx, &image, address)?;
    let function = &loaded.function;
    let mut machines = Machines(Vec::new());
    let mut ignored = Touched::default();
    let mut seen = BTreeMap::new();
    let none = BTreeSet::new();
    let unfinished = || format!("{} is too tangled to walk through", loaded.name);
    let first = walk(
        &mut file,
        &mut machines,
        function,
        &none,
        &mut ignored,
        &mut seen,
        |walk| walk.branches(),
    )?
    .ok_or_else(unfinished)?;
    let mut folding = Folding {
        name: loaded.name.clone(),
        start: loaded.start,
        size: loaded.size,
        branches: Vec::new(),
        left: Vec::new(),
        runs_compared: 0,
    };
    if first.is_empty() {
        crate::request::check()?;
        return Ok(folding);
    }

    // Only now is it worth looking through the whole library.
    let touched = surveyed(&mut file, &mut machines)?;
    let mut written: BTreeMap<u64, String> = BTreeMap::new();
    for (&global, &size) in &seen {
        if let Some(why) = file.why_written(&touched, global, size) {
            written.insert(global, why);
        }
    }
    let barred: BTreeSet<u64> = written.keys().copied().collect();
    let second = if barred.is_empty() {
        first.clone()
    } else {
        walk(
            &mut file,
            &mut machines,
            function,
            &barred,
            &mut ignored,
            &mut seen,
            |walk| walk.branches(),
        )?
        .ok_or_else(unfinished)?
    };

    let instruction = |at: u64| function.instruction(at);
    let label = |file: &File, at: u64| {
        file.name_of_data(at)
            .map_or_else(|| format!("{at:#x}"), |n| format!("{n} ({at:#x})"))
    };
    for (at, _, from) in &first {
        if second.iter().any(|(kept, _, _)| kept == at) {
            continue;
        }
        let why = from
            .iter()
            .find_map(|g| Some(format!("{}: {}", label(&file, *g), written.get(g)?)))
            .unwrap_or_else(|| "it is not fixed without the globals that are written".to_string());
        folding.left.push(Left {
            address: *at,
            instruction: instruction(*at).map(text).unwrap_or_default(),
            why,
        });
    }
    for (at, taken, from) in second {
        let Some(ins) = instruction(at) else {
            continue;
        };
        let patched = match patch_of(function, ins, taken) {
            Ok(patched) => patched,
            Err(why) => {
                folding.left.push(Left {
                    address: at,
                    instruction: text(ins),
                    why,
                });
                continue;
            }
        };
        let original = image
            .read(at, usize::from(ins.size))
            .ok_or_else(|| format!("{at:#x} is not code"))?
            .to_vec();
        let reads = from
            .iter()
            .map(|&g| {
                let width = seen.get(&g).map_or(4, |&w| w.min(8) as usize);
                let mut held = [0; 8];
                if let Some(bytes) = image.read(g, width) {
                    held[..width].copy_from_slice(bytes);
                }
                Global {
                    address: g,
                    name: file.name_of_data(g),
                    value: u64::from_le_bytes(held),
                }
            })
            .collect();
        let target = match ins.kind {
            Kind::Jump(Some(to)) => to,
            Kind::Test { target } => target,
            _ => continue,
        };
        folding.branches.push(Branch {
            address: at,
            instruction: text(ins),
            taken,
            target,
            reads,
            original,
            patched,
        });
    }
    folding.branches.sort_by_key(|b| b.address);
    folding.left.sort_by_key(|l| l.address);
    if !folding.branches.is_empty() {
        folding.runs_compared = prove(&image, &loaded, &folding.branches)?;
    }
    Ok(folding)
}

/// Run the function as it was and as folded: the same calls, writes and
/// result, and every folded branch going the way it was folded.
fn prove(image: &Image, loaded: &Loaded, branches: &[Branch]) -> Result<usize, String> {
    let function = &loaded.function;
    let mut patched = image.clone();
    for branch in branches {
        if !patched.write(branch.address, &branch.patched) {
            return Err(format!(
                "{:#x} is outside the file's segments",
                branch.address
            ));
        }
    }
    let bytes = patched
        .read(loaded.start, loaded.size as usize)
        .ok_or("the function left its segment")?;
    let code = super::code::decode(function.arch, bytes, loaded.start)?;
    let mut after = Function::new(
        function.arch,
        code,
        function.noreturn.clone(),
        &BTreeMap::new(),
    )?;
    after.arity = function.arity.clone();
    let mut before = Machine::new(function.arch, image)?;
    let mut checker = Machine::new(function.arch, &patched)?;
    let pinned = branches.iter().map(|b| (b.address, b.taken)).collect();
    same_runs(
        (&mut before, function),
        (&mut checker, &after),
        &Shape::none(),
        &HashSet::new(),
        &pinned,
        loaded.start,
    )
}

/// Write proven folds into the session. Each branch is one undo step.
pub fn apply(ctx: &mut ElfContext, folding: &Folding) -> Result<(), String> {
    for branch in &folding.branches {
        let offset = ctx
            .vaddr_to_offset(branch.address)
            .ok_or_else(|| format!("{:#x} is not mapped", branch.address))?
            as usize;
        if ctx.raw.get(offset..offset + branch.original.len()) != Some(&branch.original[..]) {
            return Err(format!(
                "the bytes at {:#x} changed since the plan was made",
                branch.address
            ));
        }
    }
    let before = (ctx.image_id(), ctx.revision());
    for branch in &folding.branches {
        ctx.patch_bytes(branch.address, &branch.patched)?;
    }
    // Folding a branch adds no store and no address, so what was surveyed
    // still covers the image: the next function need not wait for it again.
    let touched = kept()
        .iter()
        .find(|(known, _)| *known == before)
        .map(|(_, touched)| touched.clone());
    if let Some(touched) = touched {
        keep((ctx.image_id(), ctx.revision()), touched);
    }
    Ok(())
}

/// A function with branches that can be folded.
#[derive(Debug, Clone)]
pub struct Hit {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub branches: usize,
}

pub struct Listing {
    pub hits: Vec<Hit>,
    pub scanned: usize,
    /// Functions left out because the limit was reached.
    pub left: usize,
}

/// Every function with a known start that has branches to fold.
pub fn scan(ctx: &ElfContext, max_functions: usize) -> Result<Listing, String> {
    let image = Image::load(&ctx.raw)?;
    let mut file = File::new(ctx, &image)?;
    let mut machines = Machines(Vec::new());
    let mut ignored = Touched::default();
    let mut seen = BTreeMap::new();
    let none = BTreeSet::new();
    let functions: Vec<FunctionRange> = pieces(&file)
        .into_iter()
        .filter(|r| {
            let start = r.start;
            ctx.syms_map.contains_key(&start)
                || ctx
                    .unwind_table()
                    .iter()
                    .any(|row| ctx.code_address(row.start) == start)
        })
        .collect();
    let total = functions.len();
    let mut found = Vec::new();
    let mut scanned = 0;
    for range in functions.into_iter().take(max_functions) {
        crate::request::check()?;
        if scanned % 64 == 0 {
            crate::request::progress(scanned as u64, total as u64, "looking for fixed branches");
        }
        scanned += 1;
        let thumb = file.reader.machine == 40 && range.thumb;
        let Ok(loaded) = file.reader.read(&range, thumb, super::TableMode::None) else {
            continue;
        };
        if !touches_data(&file, &loaded.function) {
            continue;
        }
        let branches = walk(
            &mut file,
            &mut machines,
            &loaded.function,
            &none,
            &mut ignored,
            &mut seen,
            |walk| walk.branches(),
        )?;
        crate::request::check()?;
        if let Some(branches) = branches.filter(|b| !b.is_empty()) {
            found.push((loaded, branches));
        }
    }
    let mut hits = Vec::new();
    if !found.is_empty() {
        let touched = surveyed(&mut file, &mut machines)?;
        let barred: BTreeSet<u64> = seen
            .iter()
            .filter(|(&g, &size)| file.why_written(&touched, g, size).is_some())
            .map(|(&g, _)| g)
            .collect();
        for (loaded, first) in found {
            let count = if first.iter().all(|(_, _, from)| from.is_disjoint(&barred)) {
                first.len()
            } else {
                walk(
                    &mut file,
                    &mut machines,
                    &loaded.function,
                    &barred,
                    &mut ignored,
                    &mut seen,
                    |walk| walk.branches(),
                )?
                .map_or(0, |b| b.len())
            };
            if count > 0 {
                hits.push(Hit {
                    name: loaded.name,
                    address: loaded.start,
                    size: loaded.size,
                    branches: count,
                });
            }
        }
    }
    hits.sort_by(|a, b| b.branches.cmp(&a.branches).then(a.address.cmp(&b.address)));
    Ok(Listing {
        hits,
        scanned,
        left: total - scanned,
    })
}
