//! One path through a function, run an instruction at a time in Unicorn. Calls
//! are not entered, and every condition outside the dispatch can be forced, so
//! both sides of a branch or select are taken.

use super::code::{Arch, Cond, Ins, Kind};
use super::shape::{base_and_offset, location, slot, Function, Shape};
use std::collections::{BTreeMap, HashMap, HashSet};
use unicorn_engine::unicorn_const::{Arch as UcArch, HookType, Mode, Prot};
use unicorn_engine::{Context, RegisterARM, RegisterARM64, RegisterX86, Unicorn};

const PAGE: u64 = 0x1000;
const STACK_SIZE: u64 = 0x4_0000;
const SCRATCH_PAGES: u64 = 16;
/// Pages mapped because the code touched memory the file does not have.
const MAX_LOOSE_PAGES: usize = 512;
const MAX_IMAGE: u64 = 1 << 29;
/// No file loads higher than this.
const MAX_ADDRESS: u64 = 1 << 56;
/// A condition met this often in one path is made to go the other way, which
/// gets a path out of a loop whose bound is not known.
const LOOP_LIMIT: u32 = 8;

/// The file as it is loaded, with the addresses the file uses.
#[derive(Clone)]
pub struct Image {
    /// `(address, bytes)`, the zero-filled tail included.
    segments: Vec<(u64, Vec<u8>)>,
}

impl Image {
    pub fn load(raw: &[u8]) -> Result<Image, String> {
        use object::{Object, ObjectSegment};
        let obj = object::File::parse(raw).map_err(|e| format!("Failed to parse ELF: {e}"))?;
        let mut segments = Vec::new();
        let mut total = 0u64;
        for segment in obj.segments() {
            let data = segment
                .data()
                .map_err(|e| format!("Failed to read segment: {e}"))?;
            total = total.saturating_add(segment.size());
            if total > MAX_IMAGE {
                return Err("the loadable segments are too large to emulate".to_string());
            }
            if segment.address().saturating_add(segment.size()) > MAX_ADDRESS {
                return Err("a segment loads outside the address space".to_string());
            }
            let mut bytes = data.to_vec();
            bytes.resize((segment.size() as usize).max(data.len()), 0);
            segments.push((segment.address(), bytes));
        }
        if segments.is_empty() {
            return Err("No PT_LOAD segments: the file has no loadable code".to_string());
        }
        // The pointers the loader would write, at a load address of zero.
        crate::elf_parser::relocate(&obj, &mut segments);
        Ok(Image { segments })
    }

    pub fn read(&self, address: u64, len: usize) -> Option<&[u8]> {
        self.segments.iter().find_map(|(start, bytes)| {
            let from = usize::try_from(address.checked_sub(*start)?).ok()?;
            bytes.get(from..from.checked_add(len)?)
        })
    }

    pub fn write(&mut self, address: u64, data: &[u8]) -> bool {
        for (start, bytes) in &mut self.segments {
            let Some(from) = address
                .checked_sub(*start)
                .and_then(|o| usize::try_from(o).ok())
            else {
                continue;
            };
            if let Some(slot) = bytes.get_mut(from..from + data.len()) {
                slot.copy_from_slice(data);
                return true;
            }
        }
        false
    }
}

#[derive(Default)]
struct Memory {
    /// What each written page held before its first write.
    pristine: HashMap<u64, Vec<u8>>,
    /// `(address, size, value)` of the writes of the current step.
    writes: Vec<(u64, usize, u64)>,
    /// `(address, size)` of the reads, where they are watched.
    reads: Vec<(u64, usize)>,
    /// Pages mapped on first use.
    loose: usize,
    /// The current step reached for the last page.
    above: bool,
}

/// Registers and written memory at one point of a run.
pub struct Snapshot {
    registers: Context,
    pages: HashMap<u64, Vec<u8>>,
    known: HashSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// Reached the start of a case block.
    Case(u64),
    Return,
    /// Left the function for good: a call that does not return, a trap, a jump
    /// elsewhere.
    Exit(String),
    /// Nothing can be said about where this path goes.
    Stuck(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fork {
    /// The instruction that read the condition.
    pub address: u64,
    pub cond: Option<Cond>,
    pub taken: bool,
}

/// Something a run did that can be seen from outside the function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A value is `None` when the path did not set it itself, or the
    /// dispatch left something of its own there: it is then no argument.
    Call {
        target: u64,
        args: [Option<u64>; 4],
    },
    Write {
        address: u64,
        size: usize,
        value: u64,
    },
    Return(Option<u64>),
}

impl Event {
    /// The same thing seen from outside. A value that one side did not set
    /// says nothing about the other.
    pub fn same(&self, other: &Event) -> bool {
        let fits = |a: &Option<u64>, b: &Option<u64>| a.is_none() || b.is_none() || a == b;
        match (self, other) {
            (
                Event::Call { target, args },
                Event::Call {
                    target: other_target,
                    args: other_args,
                },
            ) => target == other_target && args.iter().zip(other_args).all(|(a, b)| fits(a, b)),
            (Event::Return(a), Event::Return(b)) => fits(a, b),
            (a, b) => a == b,
        }
    }

    /// Whether two recordings agree, over their whole length or only as far as
    /// the shorter one goes.
    pub fn agree(a: &[Event], b: &[Event], whole: bool) -> bool {
        (!whole || a.len() == b.len()) && a.iter().zip(b).all(|(a, b)| a.same(b))
    }
}

/// Which argument and result places hold something the code meant to put there.
#[derive(Default)]
struct Meant {
    registers: HashSet<String>,
    /// Bytes of memory the code wrote, for arguments passed on the stack.
    bytes: HashSet<u64>,
}

#[derive(Debug, Clone)]
pub struct Trail {
    pub end: End,
    pub forks: Vec<Fork>,
    /// The last instruction run before the dispatch was entered.
    pub leaves_by: Option<u64>,
    /// The instructions of the dispatch that were run, in order, when the run
    /// stops at case blocks.
    pub through: Vec<u64>,
    /// The registers holding constants where the run lands on a case block,
    /// with their values.
    pub constants: Vec<(String, u64)>,
    /// Ran something else between the dispatch and the next case block.
    pub impure: bool,
    /// Read the state value before writing it, outside the dispatch.
    pub reads_state_first: bool,
    /// Wrote the place the state value is kept in.
    pub sets_state: bool,
    /// The dispatch chose its way by a value that did not come from constants.
    pub data_dispatch: bool,
    pub steps: usize,
    pub events: Vec<Event>,
}

#[derive(Clone, Copy)]
pub struct Limits<'a> {
    /// What the first conditions of the path are to be, in the order met.
    pub forced: &'a [bool],
    /// Branches said to go one way every time, and which way. They are never
    /// turned, and a run that finds one going the other way fails.
    pub pinned: &'a BTreeMap<u64, bool>,
    /// Stop on reaching a case block; otherwise run to the end.
    pub stop_at_cases: bool,
    /// Record what the run does.
    pub trace: bool,
    pub max_steps: usize,
    /// Instructions whose writes are bookkeeping of the flattening, not
    /// behavior.
    pub quiet: &'a HashSet<u64>,
    /// Makes the values the outside world gives differ between runs.
    pub seed: u64,
}

/// What one instruction did when run on its own.
pub(super) struct Alone {
    /// Where execution went.
    pub pc: u64,
    /// `(address, size)` of what it read.
    pub reads: Vec<(u64, usize)>,
    /// `(address, size, value)` of what it wrote.
    pub writes: Vec<(u64, usize, u64)>,
}

pub struct Machine {
    uc: Unicorn<'static, Memory>,
    arch: Arch,
    stack_top: u64,
    scratch: u64,
    /// Registers as they are before any run.
    fresh: Context,
    /// The registers and memory slots that hold a value the function built
    /// from constants, which is what a state is made of.
    known: HashSet<String>,
}

fn fail(what: &str, error: unicorn_engine::unicorn_const::uc_error) -> String {
    format!("emulator: {what}: {error}")
}

impl Machine {
    pub fn new(arch: Arch, image: &Image) -> Result<Machine, String> {
        let (uc_arch, mode) = match arch {
            Arch::A64 => (UcArch::ARM64, Mode::LITTLE_ENDIAN),
            Arch::A32 | Arch::Thumb => (UcArch::ARM, Mode::LITTLE_ENDIAN),
            Arch::X64 => (UcArch::X86, Mode::MODE_64),
            Arch::X86 => (UcArch::X86, Mode::MODE_32),
        };
        // Held while the engine is created and initialized, which its first
        // calls below do (see `EMULATION_LOCK`).
        let _exclusive = crate::emulator::EMULATION_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut uc = Unicorn::new_with_data(uc_arch, mode, Memory::default())
            .map_err(|e| fail("start", e))?;

        let wide = matches!(arch, Arch::A64 | Arch::X64);
        let (stack, scratch, tls) = if wide {
            (0x7_0000_0000, 0x6_0000_0000, 0x5_0000_0000)
        } else {
            (0x7000_0000u64, 0x6000_0000u64, 0x5000_0000u64)
        };

        // Segments may share pages: map the union, then copy.
        let mut pages: BTreeMap<u64, u64> = BTreeMap::new();
        for (start, bytes) in &image.segments {
            let from = start & !(PAGE - 1);
            let to = (start + bytes.len() as u64 + PAGE - 1) & !(PAGE - 1);
            if to > tls {
                return Err("the file loads where the emulator keeps its stack".to_string());
            }
            let end = pages.entry(from).or_insert(to);
            *end = (*end).max(to);
        }
        let mut runs: Vec<(u64, u64)> = Vec::new();
        for (from, to) in pages {
            match runs.last_mut() {
                Some((_, end)) if from <= *end => *end = (*end).max(to),
                _ => runs.push((from, to)),
            }
        }
        for (from, to) in runs {
            uc.mem_map(from, to - from, Prot::ALL)
                .map_err(|e| fail("map segment", e))?;
        }
        for (start, bytes) in &image.segments {
            uc.mem_write(*start, bytes)
                .map_err(|e| fail("load segment", e))?;
        }
        for (from, size) in [
            (stack, STACK_SIZE),
            (scratch, SCRATCH_PAGES * PAGE),
            (tls, PAGE),
        ] {
            uc.mem_map(from, size, Prot::ALL)
                .map_err(|e| fail("map", e))?;
        }

        uc.add_mem_hook(
            HookType::MEM_WRITE,
            1,
            0,
            |uc, _access, address, size, value| {
                for page in [
                    address & !(PAGE - 1),
                    address.saturating_add(size as u64 - 1) & !(PAGE - 1),
                ] {
                    if !uc.get_data().pristine.contains_key(&page) {
                        let mut before = vec![0; PAGE as usize];
                        if uc.mem_read(page, &mut before).is_ok() {
                            uc.get_data_mut().pristine.insert(page, before);
                        }
                    }
                }
                uc.get_data_mut().writes.push((address, size, value as u64));
                true
            },
        )
        .map_err(|e| fail("watch writes", e))?;
        // Memory the file does not have reads as zero.
        let end = match arch {
            Arch::A64 => u64::MAX,
            // Unicorn keeps 52 bits of an x86-64 address.
            Arch::X64 => (1 << 52) - 1,
            _ => u32::MAX.into(),
        };
        uc.add_mem_hook(
            HookType::MEM_READ_UNMAPPED | HookType::MEM_WRITE_UNMAPPED,
            1,
            0,
            move |uc, _access, address, size, _value| {
                let first = address & !(PAGE - 1);
                let last = address.saturating_add(size as u64 - 1) & !(PAGE - 1);
                // Unicorn has trouble with the last page of the address space,
                // and crashed once a 64-bit one was mapped. `null - 16` is
                // stepped over instead (see `past_the_end`).
                if last >= end - (PAGE - 1) {
                    uc.get_data_mut().above = true;
                    return false;
                }
                for page in [first, last] {
                    if uc.get_data().loose >= MAX_LOOSE_PAGES {
                        return false;
                    }
                    if uc.mem_map(page, PAGE, Prot::READ | Prot::WRITE).is_ok() {
                        uc.get_data_mut().loose += 1;
                    }
                }
                // Unicorn also asks about pages that are there already. Saying
                // an access is handled when its memory cannot be found takes
                // Unicorn into memory it does not have.
                [address, address.saturating_add(size as u64 - 1)]
                    .iter()
                    .all(|&at| uc.mem_read(at, &mut [0]).is_ok())
            },
        )
        .map_err(|e| fail("watch memory", e))?;

        match arch {
            Arch::A64 => uc.reg_write(RegisterARM64::TPIDR_EL0, tls),
            Arch::A32 | Arch::Thumb => uc
                .reg_write(RegisterARM::C13_C0_3, tls)
                .and_then(|()| uc.reg_write(RegisterARM::FPEXC, 0x4000_0000)),
            Arch::X64 => uc.reg_write(RegisterX86::FS_BASE, tls),
            // Without a descriptor table the segment base cannot be set; reads
            // through `gs` go to low memory, which reads as anything else.
            Arch::X86 => Ok(()),
        }
        .map_err(|e| fail("set the thread register", e))?;

        let mut fresh = uc.context_alloc().map_err(|e| fail("context", e))?;
        uc.context_save(&mut fresh)
            .map_err(|e| fail("context", e))?;
        Ok(Machine {
            uc,
            arch,
            stack_top: stack + STACK_SIZE / 2,
            scratch,
            fresh,
            known: HashSet::new(),
        })
    }

    /// Back to the state before a call of the function: empty stack, the
    /// arguments pointing at zeroed buffers or holding what `seed` gives them.
    pub fn call(&mut self, seed: u64) -> Result<(), String> {
        self.known.clear();
        self.restore_pages(&HashMap::new())?;
        self.uc
            .context_restore(&self.fresh)
            .map_err(|e| fail("reset", e))?;
        let scratch = self.scratch;
        // Pointers, small numbers, all ones and numbers near a hundred; then
        // nothing but null, and null by turns with pointers.
        let argument = |i: u64| match (seed, seed % 4) {
            (4, _) => 0,
            (6, _) if i.is_multiple_of(2) => 0,
            (6, _) | (_, 0) => scratch + i * PAGE,
            (_, 1) => i + 1 + seed / 4,
            (_, 2) => u64::MAX,
            _ => 100 - i + seed / 4,
        };
        let top = self.stack_top;
        match self.arch {
            Arch::A64 => {
                const ARGS: [RegisterARM64; 8] = [
                    RegisterARM64::X0,
                    RegisterARM64::X1,
                    RegisterARM64::X2,
                    RegisterARM64::X3,
                    RegisterARM64::X4,
                    RegisterARM64::X5,
                    RegisterARM64::X6,
                    RegisterARM64::X7,
                ];
                for (i, reg) in ARGS.iter().enumerate() {
                    self.write(*reg, argument(i as u64))?;
                }
                self.write(RegisterARM64::SP, top)?;
            }
            Arch::A32 | Arch::Thumb => {
                for (i, reg) in [
                    RegisterARM::R0,
                    RegisterARM::R1,
                    RegisterARM::R2,
                    RegisterARM::R3,
                ]
                .iter()
                .enumerate()
                {
                    self.write(*reg, argument(i as u64) & 0xffff_ffff)?;
                }
                self.write(RegisterARM::SP, top)?;
            }
            Arch::X64 => {
                for (i, reg) in [
                    RegisterX86::RDI,
                    RegisterX86::RSI,
                    RegisterX86::RDX,
                    RegisterX86::RCX,
                    RegisterX86::R8,
                    RegisterX86::R9,
                ]
                .iter()
                .enumerate()
                {
                    self.write(*reg, argument(i as u64))?;
                }
                self.write(RegisterX86::RSP, top - 8)?;
            }
            Arch::X86 => {
                self.write(RegisterX86::ESP, top - 4)?;
                for i in 0..8u64 {
                    let value = (argument(i) as u32).to_le_bytes();
                    self.poke(top + i * 4, &value)?;
                }
            }
        }
        Ok(())
    }

    fn write<R: Into<i32>>(&mut self, register: R, value: u64) -> Result<(), String> {
        self.uc
            .reg_write(register, value)
            .map_err(|e| fail("write register", e))
    }

    /// A write of the runner's own, kept undoable like the code's.
    pub(super) fn poke(&mut self, address: u64, bytes: &[u8]) -> Result<(), String> {
        let page = address & !(PAGE - 1);
        if !self.uc.get_data().pristine.contains_key(&page) {
            let mut before = vec![0; PAGE as usize];
            self.uc
                .mem_read(page, &mut before)
                .map_err(|e| fail("read", e))?;
            self.uc.get_data_mut().pristine.insert(page, before);
        }
        self.uc
            .mem_write(address, bytes)
            .map_err(|e| fail("write", e))
    }

    fn restore_pages(&mut self, wanted: &HashMap<u64, Vec<u8>>) -> Result<(), String> {
        let dirty: Vec<u64> = self.uc.get_data().pristine.keys().copied().collect();
        for page in dirty {
            let bytes = match wanted.get(&page) {
                Some(bytes) => bytes.clone(),
                None => self.uc.get_data().pristine[&page].clone(),
            };
            self.uc
                .mem_write(page, &bytes)
                .map_err(|e| fail("restore memory", e))?;
        }
        Ok(())
    }

    pub fn save(&mut self) -> Result<Snapshot, String> {
        let mut registers = self.uc.context_alloc().map_err(|e| fail("context", e))?;
        self.uc
            .context_save(&mut registers)
            .map_err(|e| fail("context", e))?;
        let dirty: Vec<u64> = self.uc.get_data().pristine.keys().copied().collect();
        let mut pages = HashMap::new();
        for page in dirty {
            let mut bytes = vec![0; PAGE as usize];
            self.uc
                .mem_read(page, &mut bytes)
                .map_err(|e| fail("read", e))?;
            pages.insert(page, bytes);
        }
        Ok(Snapshot {
            registers,
            pages,
            known: self.known.clone(),
        })
    }

    pub fn restore(&mut self, snapshot: &Snapshot) -> Result<(), String> {
        self.known.clone_from(&snapshot.known);
        self.restore_pages(&snapshot.pages)?;
        self.uc
            .context_restore(&snapshot.registers)
            .map_err(|e| fail("context", e))
    }

    fn register(&self, register: i32) -> u64 {
        self.uc.reg_read(register).unwrap_or(0)
    }

    /// The word at `address`, where the image has one.
    pub fn word(&self, address: u64) -> Option<u32> {
        let mut bytes = [0; 4];
        self.uc.mem_read(address, &mut bytes).ok()?;
        Some(u32::from_le_bytes(bytes))
    }

    /// The registers known to hold constants, by name.
    fn constants(&self) -> Vec<(String, u64)> {
        let mut found: Vec<(String, u64)> = self
            .known
            .iter()
            .filter_map(|name| Some((name.clone(), self.register(self.named(name)?))))
            .collect();
        found.sort();
        found
    }

    /// Watch reads too, for running single instructions.
    pub(super) fn watch_reads(&mut self) -> Result<(), String> {
        self.uc
            .add_mem_hook(HookType::MEM_READ, 1, 0, |uc, _access, address, size, _| {
                uc.get_data_mut().reads.push((address, size));
                true
            })
            .map(|_| ())
            .map_err(|e| fail("watch reads", e))
    }

    /// Where the emulated stack pointer starts.
    pub(super) fn stack_top(&self) -> u64 {
        self.stack_top
    }

    pub(super) fn set_register(&mut self, register: i32, value: u64) -> Result<(), String> {
        self.write(register, value)
    }

    pub(super) fn get_register(&self, register: i32) -> u64 {
        self.register(register)
    }

    /// Run the one instruction at `address` with the registers as they are,
    /// report what it did, and put memory back. `None` if it cannot run.
    /// `next` is where it goes on to, when it is not a jump: stopping there
    /// spares the emulator from translating what follows, which costs many
    /// times more than the instruction.
    pub(super) fn alone(&mut self, address: u64, next: Option<u64>) -> Option<Alone> {
        let data = self.uc.get_data_mut();
        data.reads.clear();
        data.writes.clear();
        let run = match next {
            Some(next) => {
                let begin = address | u64::from(self.arch == Arch::Thumb);
                self.uc
                    .emu_start(begin, next, 0, 0)
                    .map(|()| next)
                    .map_err(|e| format!("{e} at {address:#x}"))
            }
            None => self.step(address),
        };
        let data = self.uc.get_data_mut();
        let reads = std::mem::take(&mut data.reads);
        let writes = std::mem::take(&mut data.writes);
        self.restore_pages(&HashMap::new()).ok()?;
        // Memory is as it was, so there is nothing to put back next time.
        self.uc.get_data_mut().pristine.clear();
        Some(Alone {
            pc: run.ok()?,
            reads,
            writes,
        })
    }

    fn named(&self, name: &str) -> Option<i32> {
        use RegisterARM as R;
        use RegisterARM64 as A;
        use RegisterX86 as X;
        let number = |prefix: char| name.strip_prefix(prefix)?.parse::<usize>().ok();
        match self.arch {
            Arch::A64 => [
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
            ]
            .get(number('x')?)
            .map(|&r| r.into()),
            Arch::A32 | Arch::Thumb => [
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
            ]
            .get(number('r')?)
            .map(|&r| r.into()),
            Arch::X64 | Arch::X86 => {
                let wide = self.arch == Arch::X64;
                let pick = |long: X, short: X| Some(if wide { long } else { short }.into());
                match name {
                    "rax" => pick(X::RAX, X::EAX),
                    "rcx" => pick(X::RCX, X::ECX),
                    "rdx" => pick(X::RDX, X::EDX),
                    "rsi" => pick(X::RSI, X::ESI),
                    "rdi" => pick(X::RDI, X::EDI),
                    "r8" => Some(X::R8.into()),
                    "r9" => Some(X::R9.into()),
                    _ => None,
                }
            }
        }
    }

    pub(super) fn flags(&self) -> u64 {
        self.register(match self.arch {
            Arch::A64 => RegisterARM64::NZCV.into(),
            Arch::A32 | Arch::Thumb => RegisterARM::CPSR.into(),
            Arch::X64 | Arch::X86 => RegisterX86::EFLAGS.into(),
        })
    }

    pub(super) fn set_flags(&mut self, flags: u64) -> Result<(), String> {
        match self.arch {
            Arch::A64 => self.write(RegisterARM64::NZCV, flags),
            Arch::A32 | Arch::Thumb => self.write(RegisterARM::CPSR, flags),
            Arch::X64 | Arch::X86 => self.write(RegisterX86::EFLAGS, flags),
        }
    }

    fn first_arguments(&mut self, meant: &Meant, passed: Option<usize>) -> [Option<u64>; 4] {
        let known = |at: usize, set: bool| passed.map_or(set, |n| at < n);
        let names: [&str; 4] = match self.arch {
            Arch::A64 => ["x0", "x1", "x2", "x3"],
            Arch::A32 | Arch::Thumb => ["r0", "r1", "r2", "r3"],
            Arch::X64 => ["rdi", "rsi", "rdx", "rcx"],
            Arch::X86 => {
                let sp = self.register(RegisterX86::ESP.into());
                return std::array::from_fn(|i| {
                    let at = sp + 4 * i as u64;
                    let mut word = [0; 4];
                    let _ = self.uc.mem_read(at, &mut word);
                    known(i, meant.bytes.contains(&at)).then(|| u64::from(u32::from_le_bytes(word)))
                });
            }
        };
        let values = self.argument_registers();
        std::array::from_fn(|i| known(i, meant.registers.contains(names[i])).then_some(values[i]))
    }

    fn argument_registers(&self) -> [u64; 4] {
        match self.arch {
            Arch::A64 => [
                RegisterARM64::X0,
                RegisterARM64::X1,
                RegisterARM64::X2,
                RegisterARM64::X3,
            ]
            .map(|r| self.register(r.into())),
            Arch::A32 | Arch::Thumb => [
                RegisterARM::R0,
                RegisterARM::R1,
                RegisterARM::R2,
                RegisterARM::R3,
            ]
            .map(|r| self.register(r.into())),
            Arch::X64 => [
                RegisterX86::RDI,
                RegisterX86::RSI,
                RegisterX86::RDX,
                RegisterX86::RCX,
            ]
            .map(|r| self.register(r.into())),
            Arch::X86 => [0; 4],
        }
    }

    fn result(&self) -> u64 {
        self.register(match self.arch {
            Arch::A64 => RegisterARM64::X0.into(),
            Arch::A32 | Arch::Thumb => RegisterARM::R0.into(),
            Arch::X64 => RegisterX86::RAX.into(),
            Arch::X86 => RegisterX86::EAX.into(),
        })
    }

    /// What a call that is not entered leaves behind.
    fn answer(&mut self, value: u64) -> Result<(), String> {
        match self.arch {
            Arch::A64 => self.write(RegisterARM64::X0, value),
            Arch::A32 | Arch::Thumb => self.write(RegisterARM::R0, value),
            Arch::X64 => self.write(RegisterX86::RAX, value),
            Arch::X86 => self.write(RegisterX86::EAX, value),
        }
    }

    /// i386 position independent code asks for its address with a tiny callee
    /// (`mov ebx, [esp] ; ret`), which has to happen.
    fn pc_thunk(&mut self, target: u64, back: u64) -> bool {
        if self.arch != Arch::X86 {
            return false;
        }
        let mut code = [0; 4];
        if self.uc.mem_read(target, &mut code).is_err() {
            return false;
        }
        if code[0] != 0x8b || code[2] != 0x24 || code[3] != 0xc3 || code[1] & 0xc7 != 0x04 {
            return false;
        }
        const BY_NUMBER: [RegisterX86; 8] = [
            RegisterX86::EAX,
            RegisterX86::ECX,
            RegisterX86::EDX,
            RegisterX86::EBX,
            RegisterX86::ESP,
            RegisterX86::EBP,
            RegisterX86::ESI,
            RegisterX86::EDI,
        ];
        self.write(BY_NUMBER[usize::from(code[1] >> 3 & 7)], back)
            .is_ok()
    }

    /// Run `ins`. One that reaches into the last page reads zeros and writes
    /// nothing, as with any other memory the file does not have.
    fn past_the_end(&mut self, ins: &Ins) -> Result<u64, String> {
        self.uc.get_data_mut().above = false;
        let run = self.step(ins.address);
        if run.is_ok() || !self.uc.get_data().above {
            return run;
        }
        // A base that would have been moved on keeps its value.
        let base = ins.operands.split_once('[').map_or("", |(_, rest)| rest);
        let moved = ins.operands.contains("]!") || ins.operands.contains("], ");
        for name in &ins.writes {
            if moved && base.contains(name.as_str()) {
                continue;
            }
            if let Some(register) = self.named(name) {
                self.uc
                    .reg_write(register, 0)
                    .map_err(|e| fail("write a register", e))?;
            }
        }
        Ok(ins.address + u64::from(ins.size))
    }

    /// Run one instruction and say where execution is afterwards.
    fn step(&mut self, address: u64) -> Result<u64, String> {
        let begin = address | u64::from(self.arch == Arch::Thumb);
        self.uc
            .emu_start(begin, u64::MAX, 0, 1)
            .map_err(|e| format!("{e} at {address:#x}"))?;
        let pc = self.uc.pc_read().map_err(|e| fail("read pc", e))?;
        Ok(match self.arch {
            Arch::A32 | Arch::Thumb => pc & !1,
            _ => pc,
        })
    }

    /// Follow one path from `from`, with the registers and memory as they are.
    pub fn follow(
        &mut self,
        function: &Function,
        shape: &Shape,
        from: u64,
        limits: Limits<'_>,
    ) -> Result<Trail, String> {
        // Two instances of Unicorn must not run at once in one process.
        let _exclusive = crate::emulator::EMULATION_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let arch = self.arch;
        let mut trail = Trail {
            end: End::Return,
            forks: Vec::new(),
            leaves_by: None,
            through: Vec::new(),
            constants: Vec::new(),
            impure: false,
            reads_state_first: false,
            sets_state: false,
            data_dispatch: false,
            steps: 0,
            events: Vec::new(),
        };
        let mut pc = from;
        let mut visits: HashMap<u64, u32> = HashMap::new();
        let mut dispatching = false;
        let mut outside = None;
        let mut calls = 0u64;
        // The conditions chosen since the flags were last written, a bit for
        // each pair. Reading one again is not another choice.
        let mut settled = 0u16;
        // At the start of the function the arguments are the caller's; at the
        // start of a case block nothing is known to be one.
        let mut meant = Meant::default();
        if from == function.start {
            for name in [
                "x0", "x1", "x2", "x3", "r0", "r1", "r2", "r3", "rdi", "rsi", "rdx", "rcx",
            ] {
                meant.registers.insert(name.to_string());
            }
        }
        // Whether the flags come from comparing constants.
        let mut flags_known = false;
        // Reads and writes are only followed for a state kept in memory.
        let state_in_memory = shape.state.starts_with('[');

        trail.end = loop {
            if trail.steps > 0 && limits.stop_at_cases && shape.cases.binary_search(&pc).is_ok() {
                trail.constants = self.constants();
                break End::Case(pc);
            }
            let Some(ins) = function.instruction(pc) else {
                break End::Exit(format!("left the function for {pc:#x}"));
            };
            trail.steps += 1;
            if trail.steps > limits.max_steps {
                break End::Stuck("step limit reached".to_string());
            }
            if trail.steps.is_multiple_of(4096) {
                crate::request::check()?;
            }

            let dispatch = shape.in_dispatch(pc);
            if dispatch {
                if limits.stop_at_cases {
                    trail.through.push(pc);
                }
                if !dispatching {
                    dispatching = true;
                    trail.leaves_by = outside;
                }
            } else {
                trail.impure |= dispatching && limits.stop_at_cases;
                outside = Some(pc);
                if state_in_memory
                    && !trail.sets_state
                    && state_access(arch, ins, &shape.state) == Access::Read
                {
                    trail.reads_state_first = true;
                }
            }
            trail.sets_state |= writes_place(arch, ins, &shape.state);

            // Which way the condition of this instruction goes.
            let select = match ins.kind {
                Kind::Select(cond) => Some(cond),
                _ => None,
            };
            let mut taken = true;
            if let Some(cond) = ins.predicate.or(select) {
                let natural = cond.holds(arch, self.flags());
                let bit = 1u16 << (cond.0 >> 1);
                let pinned = limits.pinned.get(&pc);
                if pinned.is_some_and(|&way| way != natural) {
                    return Err(wrong_way(pc));
                }
                taken = if dispatch || settled & bit != 0 || pinned.is_some() {
                    natural
                } else {
                    settled |= bit;
                    decide(
                        &mut trail,
                        &mut visits,
                        limits.forced,
                        pc,
                        Some(cond),
                        natural,
                    )
                };
                if taken != natural {
                    let flags = cond.set(arch, self.flags(), taken);
                    self.set_flags(flags)?;
                }
            }
            if dispatch {
                trail.data_dispatch |= match ins.kind {
                    Kind::Test { .. } => ins
                        .parts()
                        .first()
                        .is_some_and(|p| !constant(arch, p, &self.known)),
                    _ => ins.predicate.is_some() && !flags_known,
                };
            }
            if let Some(known) = follow_constants(arch, ins, &mut self.known) {
                flags_known = known;
            }
            if ins.predicate.is_some() && !taken {
                pc = ins.next();
                continue;
            }

            let next = ins.next();
            if ins.sets_flags {
                settled = 0;
            }
            match ins.kind {
                Kind::It => pc = next,
                Kind::Trap => break End::Exit("trap".to_string()),
                Kind::Return => {
                    if limits.trace {
                        let name = match arch {
                            Arch::A64 => "x0",
                            Arch::A32 | Arch::Thumb => "r0",
                            Arch::X64 | Arch::X86 => "rax",
                        };
                        let value = meant.registers.contains(name).then(|| self.result());
                        trail.events.push(Event::Return(value));
                    }
                    break End::Return;
                }
                Kind::Jump(Some(target)) => pc = target,
                Kind::Call(target) => {
                    if function.noreturn.contains(&pc) {
                        if limits.trace {
                            let args =
                                self.first_arguments(&meant, function.arity.get(&pc).copied());
                            trail.events.push(Event::Call {
                                target: target.unwrap_or(0),
                                args,
                            });
                        }
                        break End::Exit("a call that does not return".to_string());
                    }
                    match target {
                        // `call next ; pop reg` reads the address.
                        Some(to) if arch.is_x86() && to == next => pc = self.step(pc)?,
                        Some(to) if self.pc_thunk(to, next) => pc = next,
                        _ => {
                            if limits.trace {
                                let args =
                                    self.first_arguments(&meant, function.arity.get(&pc).copied());
                                trail.events.push(Event::Call {
                                    target: target.unwrap_or(0),
                                    args,
                                });
                            }
                            calls += 1;
                            let value = if limits.seed == 0 {
                                0
                            } else {
                                mix(limits.seed ^ target.unwrap_or(1).rotate_left(17) ^ calls) & 3
                            };
                            self.answer(value)?;
                            // The result is a value the code asked for.
                            meant.registers.insert(
                                match arch {
                                    Arch::A64 => "x0",
                                    Arch::A32 | Arch::Thumb => "r0",
                                    Arch::X64 | Arch::X86 => "rax",
                                }
                                .to_string(),
                            );
                            pc = next;
                        }
                    }
                }
                Kind::Test { target } => {
                    let after = match self.step(pc) {
                        Ok(after) => after,
                        Err(why) => break End::Stuck(why),
                    };
                    let natural = after == target && target != next;
                    let pinned = limits.pinned.get(&pc);
                    if pinned.is_some_and(|&way| way != natural) {
                        return Err(wrong_way(pc));
                    }
                    let taken = if dispatch || pinned.is_some() {
                        natural
                    } else {
                        decide(&mut trail, &mut visits, limits.forced, pc, None, natural)
                    };
                    pc = if taken { target } else { next };
                }
                Kind::Other | Kind::Select(_) | Kind::Jump(None) => {
                    // A predicated instruction runs as a plain one: inside an
                    // `it` block the short forms must leave the flags alone.
                    let keep = (arch.is_arm32() && ins.predicate.is_some() && !ins.sets_flags)
                        .then(|| self.flags());
                    self.uc.get_data_mut().writes.clear();
                    let after = match self.past_the_end(ins) {
                        Ok(after) => after,
                        Err(why) => break End::Stuck(why),
                    };
                    if let Some(flags) = keep {
                        self.set_flags(flags)?;
                    }
                    for written in written_registers(arch, ins) {
                        // A number the dispatcher chose for itself is nobody's
                        // value. Anything else it writes is work of the
                        // function that was folded into it.
                        if dispatch && self.known.contains(&written) {
                            meant.registers.remove(&written);
                        } else {
                            meant.registers.insert(written);
                        }
                    }
                    if !dispatch {
                        for &(address, size, _) in &self.uc.get_data().writes {
                            meant.bytes.extend(address..address + size as u64);
                        }
                    }
                    if limits.trace && !dispatch && !limits.quiet.contains(&pc) {
                        for &(address, size, value) in &self.uc.get_data().writes {
                            trail.events.push(Event::Write {
                                address,
                                size,
                                value,
                            });
                        }
                    }
                    pc = after;
                }
            }
        };
        Ok(trail)
    }
}

fn wrong_way(address: u64) -> String {
    format!("the branch at {address:#x} went the other way in a run; nothing was changed")
}

fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// The value of the next condition: what the caller asked for, else what the
/// flags say. Each condition is a choice once; met again it follows the flags,
/// and in a long loop it is turned to get out.
fn decide(
    trail: &mut Trail,
    visits: &mut HashMap<u64, u32>,
    forced: &[bool],
    address: u64,
    cond: Option<Cond>,
    natural: bool,
) -> bool {
    let seen = visits.entry(address).or_insert(0);
    *seen += 1;
    if *seen == 1 {
        let taken = forced.get(trail.forks.len()).copied().unwrap_or(natural);
        trail.forks.push(Fork {
            address,
            cond,
            taken,
        });
        return taken;
    }
    if *seen >= LOOP_LIMIT {
        if let Some(first) = trail.forks.iter().find(|f| f.address == address) {
            return !first.taken;
        }
    }
    natural
}

#[derive(PartialEq, Eq)]
pub enum Access {
    None,
    Read,
    Write,
}

/// How an instruction uses the memory slot the state value is kept in.
pub fn state_access(arch: Arch, ins: &Ins, state: &str) -> Access {
    let parts = ins.parts();
    let Some(at) = parts
        .iter()
        .position(|p| location(arch, p).as_deref() == Some(state))
    else {
        return Access::None;
    };
    let name = ins.mnemonic.trim_end_matches(".w");
    let stores = if arch.is_x86() {
        at == 0 && name.starts_with("mov")
    } else {
        name.starts_with("st")
    };
    if stores {
        Access::Write
    } else {
        Access::Read
    }
}

/// The registers an instruction gives a value.
fn written_registers(arch: Arch, ins: &Ins) -> Vec<String> {
    let parts = ins.parts();
    let count = if ins.mnemonic.starts_with("ldp") {
        2
    } else {
        1
    };
    parts
        .iter()
        .take(count)
        .filter_map(|p| location(arch, p))
        .filter(|name| !name.starts_with('[') && writes_place(arch, ins, name) || count == 2)
        // And those the operands do not show as written.
        .chain(ins.writes.iter().cloned())
        .collect()
}

/// Whether an instruction puts a value into the register or memory slot.
pub fn writes_place(arch: Arch, ins: &Ins, place: &str) -> bool {
    if place.starts_with('[') {
        return state_access(arch, ins, place) == Access::Write;
    }
    let name = ins.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
    let reads_only = name.starts_with("st")
        || matches!(
            name,
            "cmp" | "cmn" | "tst" | "teq" | "test" | "push" | "cbz" | "cbnz" | "tbz" | "tbnz"
        )
        || matches!(ins.kind, Kind::Jump(_) | Kind::Call(_) | Kind::Return);
    !reads_only
        && ins
            .parts()
            .first()
            .and_then(|first| location(arch, first))
            .as_deref()
            == Some(place)
}

/// Whether an operand's value is built from constants only.
fn constant(arch: Arch, operand: &str, known: &HashSet<String>) -> bool {
    let text = operand.trim();
    let number = text.trim_start_matches('#').trim_start_matches('-');
    if number.starts_with(|c: char| c.is_ascii_digit()) || matches!(text, "wzr" | "xzr") {
        return true;
    }
    // ARM keeps wide constants beside the code.
    if arch.is_arm32() && text.starts_with("[pc") {
        return true;
    }
    match location(arch, text) {
        Some(place) => known.contains(&place),
        // A shift amount, a condition name, an extension.
        None => !text.contains('['),
    }
}

/// Carry along which places hold constants. Returns whether the flags do,
/// when the instruction sets them.
fn follow_constants(arch: Arch, ins: &Ins, known: &mut HashSet<String>) -> Option<bool> {
    let name = ins.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
    let parts = ins.parts();
    if let Kind::Call(target) = ins.kind {
        if arch.is_x86() && target == Some(ins.next()) {
            return None;
        }
        // Whatever a call may change is no constant any more.
        let changed: &[&str] = match arch {
            Arch::A64 => &[
                "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12",
                "x13", "x14", "x15", "x16", "x17",
            ],
            Arch::A32 | Arch::Thumb => &["r0", "r1", "r2", "r3", "r12"],
            Arch::X64 => &["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"],
            Arch::X86 => &["rax", "rcx", "rdx"],
        };
        for register in changed {
            known.remove(*register);
        }
        return Some(false);
    }
    if matches!(
        ins.kind,
        Kind::Jump(_) | Kind::Return | Kind::It | Kind::Trap
    ) {
        return None;
    }
    // Where the second register of a pair goes.
    let second = |first: &str, place: &str| {
        let width = match first.chars().next() {
            Some('x' | 'd') => 8,
            Some('q') => 16,
            _ => 4,
        };
        base_and_offset(arch, place).map(|(base, offset)| slot(arch, &base, offset + width))
    };
    let all = |known: &HashSet<String>, sources: &[&str]| {
        sources.iter().all(|s| constant(arch, s, known))
    };
    let set = |known: &mut HashSet<String>, operand: &str, value: bool| {
        if let Some(place) = location(arch, operand) {
            // A predicated write may not happen: both values must be constant.
            let value = value && (ins.predicate.is_none() || known.contains(&place));
            if value {
                known.insert(place);
            } else {
                known.remove(&place);
            }
        }
    };
    let compares = matches!(
        name,
        "cmp" | "cmn" | "tst" | "teq" | "test" | "ccmp" | "ccmn"
    );
    if compares {
        let sources = if name.starts_with("ccm") {
            &parts[..parts.len().min(2)]
        } else {
            &parts[..]
        };
        return Some(all(known, sources));
    }
    let flags = |value: bool| ins.sets_flags.then_some(value);
    match (name, parts.as_slice()) {
        ("stp" | "strd", [a, b, to, ..]) => {
            let (first, next) = (constant(arch, a, known), constant(arch, b, known));
            if let Some(place) = location(arch, to) {
                set(known, to, first);
                if let Some(after) = second(a, &place) {
                    if next {
                        known.insert(after);
                    } else {
                        known.remove(&after);
                    }
                }
            }
            None
        }
        ("ldp" | "ldrd", [a, b, from, ..]) => {
            let place = location(arch, from);
            let first = place.as_ref().is_some_and(|p| known.contains(p));
            let next = place
                .and_then(|p| second(a, &p))
                .is_some_and(|p| known.contains(&p));
            set(known, a, first);
            set(known, b, next);
            None
        }
        _ if !arch.is_x86() && name.starts_with("st") => {
            if let [from, slot, ..] = parts.as_slice() {
                let value = constant(arch, from, known);
                set(known, slot, value);
            }
            None
        }
        ("push" | "nop" | "endbr64" | "endbr32", _) => None,
        ("pop", _) => {
            for part in &parts {
                for register in part.trim_matches(['{', '}']).split(',') {
                    set(known, register, false);
                }
            }
            None
        }
        ("adr" | "adrp" | "lea", [to, ..]) => {
            set(known, to, true);
            None
        }
        ("xor" | "sub", [to, from]) if arch.is_x86() && to == from => {
            set(known, to, true);
            flags(true)
        }
        (_, [to, rest @ ..]) => {
            // Which operands the result is made of.
            let keeps_destination = if arch.is_x86() {
                !(name.starts_with("mov") || name.starts_with("set"))
            } else {
                matches!(name, "movk" | "movt")
                    || (rest.len() == 1
                        && !(name.starts_with("mov")
                            || name.starts_with("mvn")
                            || name.starts_with("ldr")
                            || name.starts_with("ldu")
                            || name.starts_with("sxt")
                            || name.starts_with("uxt")
                            || name.starts_with("cset")))
            };
            let value = all(known, rest)
                && (!keeps_destination || constant(arch, to, known))
                // `set` picks between two numbers.
                || name.starts_with("set") || name.starts_with("cset");
            set(known, to, value);
            flags(value)
        }
        _ => flags(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// `null - 16` asks for the last page there is. Mapped after other pages,
    /// Unicorn could not find it again and took the whole process down, so it
    /// is never mapped; the load reads zero all the same.
    #[test]
    fn a_read_from_the_top_of_memory_reads_zero() {
        // Put -16 in a register, then load a word from it.
        let cases: [(Arch, &[u8], u64); 5] = [
            (
                Arch::A64,
                &[0xe0, 0x01, 0x80, 0x92, 0x01, 0x00, 0x40, 0xb9],
                0x1004,
            ),
            (
                Arch::A32,
                &[0x0f, 0x00, 0xe0, 0xe3, 0x00, 0x10, 0x90, 0xe5],
                0x1004,
            ),
            (Arch::Thumb, &[0x6f, 0xf0, 0x0f, 0x00, 0x01, 0x68], 0x1004),
            (
                Arch::X64,
                &[0x48, 0xc7, 0xc0, 0xf0, 0xff, 0xff, 0xff, 0x8b, 0x08],
                0x1007,
            ),
            (
                Arch::X86,
                &[0xb8, 0xf0, 0xff, 0xff, 0xff, 0x8b, 0x08],
                0x1005,
            ),
        ];
        for (arch, code, load) in cases {
            println!("{arch:?}");
            let image = Image {
                segments: vec![(0x1000, code.to_vec())],
            };
            let mut machine = Machine::new(arch, &image).unwrap();
            machine.call(0).unwrap();
            // Other pages first, as earlier functions leave them mapped.
            let pointer = match arch {
                Arch::X64 | Arch::X86 => RegisterX86::RAX as i32,
                Arch::A64 => RegisterARM64::X0 as i32,
                Arch::A32 | Arch::Thumb => RegisterARM::R0 as i32,
            };
            assert_eq!(machine.step(0x1000).unwrap(), load);
            for at in [
                0x1_0001_de00u64,
                0xc_0000_5000,
                0x5_ffff_ffff,
                0xc8a4_e559,
                0x9c45_ca7a,
                0xc69_c79f,
                0x1_0102_464c_45af,
                0x18_0019_0040_0008,
                0x1_00b7_000b,
                0x6_0001_ff0e,
            ] {
                if matches!(arch, Arch::A64 | Arch::X64) {
                    machine.uc.reg_write(pointer, at).unwrap();
                    assert!(machine.step(load).is_ok(), "{arch:?} {at:#x}");
                }
            }
            let top = 0u64.wrapping_sub(16);
            machine.uc.reg_write(pointer, top).unwrap();
            let bytes = &code[(load - 0x1000) as usize..];
            let ins = crate::cff::code::decode(arch, bytes, load).unwrap();
            let next = load + u64::from(ins[0].size);
            assert_eq!(machine.past_the_end(&ins[0]), Ok(next), "{arch:?}");
            // Nothing was mapped there, and what was loaded is zero.
            let top = match arch {
                Arch::A64 | Arch::X64 => top,
                _ => top & 0xffff_ffff,
            };
            assert!(machine.uc.mem_read(top, &mut [0; 4]).is_err(), "{arch:?}");
            let into = machine.named(&ins[0].writes[0]).unwrap();
            assert_eq!(machine.register(into), 0, "{arch:?}");
        }
    }

    /// See `EMULATION_LOCK`: the race itself is too rare to test.
    #[test]
    fn an_engine_is_not_created_while_another_runs() {
        let file = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/flatten_aarch64_O0.so"
        );
        let image = Image::load(&std::fs::read(file).unwrap()).unwrap();
        let held = crate::emulator::EMULATION_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (sender, receiver) = std::sync::mpsc::channel();
        let maker = std::thread::spawn(move || {
            sender
                .send(Machine::new(Arch::A64, &image).is_ok())
                .unwrap();
        });
        assert!(
            receiver.recv_timeout(Duration::from_millis(300)).is_err(),
            "an engine was created while the lock was held"
        );
        drop(held);
        assert!(receiver.recv_timeout(Duration::from_secs(60)).unwrap());
        maker.join().unwrap();
    }
}
