//! Jump-table (switch dispatch) recovery for every architecture.
//!
//! A dense `switch` becomes a bounds check, a table read indexed by the
//! selector and an indirect jump. The instructions differ, the arithmetic does
//! not:
//!
//! ```text
//! AArch64   adr x9, table; adr x10, code; ldrh w11, [x9, x8, lsl #1]
//!           add x10, x10, x11, lsl #2; br x10
//! A32       add r2, pc, #4; ldr r0, [r2, r0, lsl #2]; add pc, r2, r0
//! Thumb     tbb [pc, r0]
//! x86-64    movsxd rcx, dword ptr [rdx + rcx*4]; add rcx, rdx; jmp rcx
//! i386      add ecx, dword ptr [ecx + edx*4 - 0x1b1c]; jmp ecx
//! ```
//!
//! So the search does not look for instructions. It follows values through the
//! lifted statements: constants, "some unknown number plus a constant", and an
//! entry read from a table at such a number. It also follows what a branch
//! proves about a number (`x <= 6`). An indirect jump to a table entry with a
//! proven bound is a switch. A table is used only when EVERY target lies in the
//! function; a misread one is dropped rather than turned into a bogus `switch`.

use crate::decompiler::arch::ArchKind;
use crate::decompiler::ir::{BinaryOp, IrBlock, IrExpr, IrStmt, IrType, UnaryOp};
use crate::decompiler::lifters::flags;
use crate::elf_parser::ElfContext;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

/// Upper bound on recovered cases. Bigger dispatches fall back to gotos
/// rather than reading hundreds of KB of unverified table data.
pub const MAX_CASES: u64 = 512;

/// Functions with more blocks than this are not searched.
const MAX_BLOCKS: usize = 20_000;

/// The variable that keeps a selector whose register the dispatch overwrites.
const SELECTOR_COPY: &str = "switch_index";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumpTable {
    /// Address of the block that ends in the indirect branch.
    pub block_start: u64,
    /// Address of the indirect branch.
    pub branch: u64,
    /// The value the cases are about, as it can be read at the branch.
    pub selector: IrExpr,
    /// The register `selector` is in, for listings.
    pub selector_reg: String,
    /// `(case value, target address)`, in table order.
    pub cases: Vec<(i64, u64)>,
    /// Where the bounds check goes when the selector is out of range.
    pub default_target: Option<u64>,
    /// The bytes of the function the table takes up: ARM keeps it in the code.
    pub inline_data: Option<Range<u64>>,
    /// The selector has to be saved before this statement of the block.
    pub(crate) copy: Option<(usize, IrExpr)>,
}

impl JumpTable {
    /// All addresses this dispatch can reach, for CFG edges.
    pub fn targets(&self) -> Vec<u64> {
        let mut out: Vec<u64> = self.cases.iter().map(|(_, t)| *t).collect();
        if let Some(d) = self.default_target {
            if !out.contains(&d) {
                out.push(d);
            }
        }
        out
    }
}

/// The function the blocks belong to.
pub(crate) struct Code<'a> {
    pub ctx: &'a ElfContext,
    pub arch: ArchKind,
    pub thumb: bool,
    pub range: Range<u64>,
}

type RegId = u16;

/// From when on a register holds a value nobody described.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Since {
    Start,
    /// The call at this block and statement.
    Call(u32, u32),
    /// The entry of this block, reached with different values.
    Merge(u32),
}

/// Where an unknown number comes from. Equal origins mean equal numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Origin {
    Register(Since, RegId),
    /// The n-th unknown result of the statement at (block, statement), which
    /// has at most this many bits.
    Statement(u32, u32, u16, u8),
    /// A byte or halfword of another number, by its place in `Search::parts`.
    Part(u32),
    /// What was read from a table, by its place in `Search::entries`.
    Entry(u32),
}

/// The low `bits` of `origin + add`, zero-extended: 32 or 64. Smaller parts are
/// numbers of their own, because code goes on to calculate with them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Index {
    origin: Origin,
    add: u64,
    bits: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    Unknown,
    Const(u64),
    Index(Index),
    /// `base + index * scale`
    Scaled {
        index: Index,
        scale: u64,
        base: u64,
    },
    Entry(Entry),
}

/// `base + scale * table[index]`, with the entry for index 0 at `table`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    index: Index,
    table: u64,
    stride: u64,
    size: u32,
    signed: bool,
    scale: u64,
    base: u64,
}

/// The low `bits` of `origin + add` are less than `count`; otherwise the code
/// went to `default`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bound {
    index: Index,
    count: u64,
    default: Option<u64>,
}

/// What is known at one place in the code.
#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    since: Since,
    regs: BTreeMap<RegId, Value>,
    /// Memory at `origin + offset`: size in bytes and value.
    slots: BTreeMap<(Origin, u64), (u32, Value)>,
    bounds: Vec<Bound>,
    choices: Vec<Choice>,
}

/// `index >= limit`, unsigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Test {
    index: Index,
    limit: u64,
}

/// A register set by a conditional instruction: `movhi r0, #0`. A branch on the
/// same condition tells which value it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Choice {
    test: Test,
    reg: RegId,
    /// What the register holds as long as it is not written again.
    unknown: Value,
    /// Its value when the test holds and when not.
    values: [Value; 2],
}

fn mask(value: u64, bits: u32) -> u64 {
    if bits >= 64 {
        value
    } else {
        value & ((1 << bits) - 1)
    }
}

fn signed(value: u64, bits: u32) -> i64 {
    if bits >= 64 {
        value as i64
    } else {
        ((value << (64 - bits)) as i64) >> (64 - bits)
    }
}

/// Every register `expr` reads.
fn reads(arch: ArchKind, expr: &IrExpr, out: &mut BTreeSet<String>) {
    match expr {
        IrExpr::Reg(name, _) => {
            out.insert(arch.normalize_sub_register(name));
        }
        IrExpr::Unary(_, inner, _) => reads(arch, inner, out),
        IrExpr::Binary(_, l, r, _) => {
            reads(arch, l, out);
            reads(arch, r, out);
        }
        IrExpr::Load { ptr, .. } => reads(arch, ptr, out),
        IrExpr::Ternary {
            cond,
            true_val,
            false_val,
            ..
        } => {
            reads(arch, cond, out);
            reads(arch, true_val, out);
            reads(arch, false_val, out);
        }
        IrExpr::Call { target, args, .. } => {
            reads(arch, target, out);
            args.iter().for_each(|a| reads(arch, a, out));
        }
        IrExpr::Const(_) | IrExpr::StringLit(_) | IrExpr::StackVar { .. } => {}
    }
}

/// Turns the registers read after `stmt` into those read from it on.
fn live_before(arch: ArchKind, stmt: &IrStmt, live: &mut BTreeSet<String>) {
    let written = |dst: &IrExpr, live: &mut BTreeSet<String>| match dst {
        IrExpr::Reg(name, _) => {
            // A 16-bit or 8-bit part leaves the rest as it was.
            let whole = arch.normalize_sub_register(name);
            if whole == *name || name.starts_with(['w', 'e']) || name.ends_with('d') {
                live.remove(&whole);
            }
        }
        IrExpr::Load { ptr, .. } => reads(arch, ptr, live),
        _ => {}
    };
    match stmt {
        IrStmt::Assign { dst, src } => {
            written(dst, live);
            reads(arch, src, live);
        }
        IrStmt::Store { ptr, val, .. } => {
            reads(arch, ptr, live);
            reads(arch, val, live);
        }
        IrStmt::DivRem {
            quot_dst,
            rem_dst,
            dividend_high,
            dividend_low,
            divisor,
            ..
        } => {
            written(quot_dst, live);
            written(rem_dst, live);
            for value in [dividend_high, dividend_low, divisor] {
                reads(arch, value, live);
            }
        }
        IrStmt::Call {
            target,
            args,
            ret_dst,
            ..
        } => {
            if let Some(dst) = ret_dst {
                written(dst, live);
            }
            reads(arch, target, live);
            args.iter().for_each(|a| reads(arch, a, live));
        }
        IrStmt::Branch { cond, .. } => {
            if let Some(cond) = cond {
                reads(arch, cond, live);
            }
        }
        IrStmt::IndirectBranch { target } => reads(arch, target, live),
        IrStmt::Return(Some(value)) => reads(arch, value, live),
        IrStmt::Return(None) => {
            live.insert(arch.default_return_register().to_string());
        }
        IrStmt::Asm(text) => live.extend(
            text.split(|c: char| !c.is_ascii_alphanumeric())
                .map(|word| arch.normalize_sub_register(word)),
        ),
        IrStmt::Trap | IrStmt::Comment(_) => {}
    }
}

/// A `switch` needs no table: drop what the dispatching blocks compute only to
/// find the target, such as the read of the table.
pub(crate) fn drop_dispatch(
    arch: ArchKind,
    blocks: &mut [IrBlock],
    tables: &mut BTreeMap<u64, JumpTable>,
) {
    if tables.is_empty() {
        return;
    }
    let at: HashMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start_address, i))
        .collect();
    let n = blocks.len();
    let mut entry: Vec<BTreeSet<String>> = vec![BTreeSet::new(); n];
    // The registers live at the start of a block. `visit` gets the statements
    // whose result nobody reads.
    let walk = |block: &IrBlock,
                i: usize,
                entry: &[BTreeSet<String>],
                mut visit: Option<&mut Vec<bool>>| {
        let table = tables.get(&block.end_address);
        let mut live = BTreeSet::new();
        if i + 1 < n {
            live.extend(entry[i + 1].iter().cloned());
        }
        for (k, stmt) in block.stmts.iter().enumerate().rev() {
            match (stmt, table) {
                (IrStmt::Branch { cond, target }, _) => {
                    if cond.is_none() {
                        live.clear();
                    }
                    if let Some(to) = at.get(target) {
                        live.extend(entry[*to].iter().cloned());
                    }
                }
                (IrStmt::IndirectBranch { .. }, Some(table)) => {
                    live.clear();
                    for to in table.targets().iter().filter_map(|t| at.get(t)) {
                        live.extend(entry[*to].iter().cloned());
                    }
                    reads(arch, &table.selector, &mut live);
                    continue;
                }
                (IrStmt::Return(_) | IrStmt::Trap | IrStmt::IndirectBranch { .. }, _) => {
                    live.clear()
                }
                _ => {}
            }
            if let (Some(unused), IrStmt::Assign { dst, src }) = (&mut visit, stmt) {
                let pure = !matches!(src, IrExpr::Call { .. });
                if let (true, IrExpr::Reg(name, _)) = (pure, dst) {
                    if !live.contains(&arch.normalize_sub_register(name)) {
                        unused[k] = true;
                        continue;
                    }
                }
            }
            live_before(arch, stmt, &mut live);
        }
        live
    };
    let mut changed = true;
    while changed {
        if crate::request::stopped() {
            return;
        }
        changed = false;
        for i in (0..n).rev() {
            let live = walk(&blocks[i], i, &entry, None);
            if live != entry[i] {
                entry[i] = live;
                changed = true;
            }
        }
    }
    let mut unused: Vec<(usize, Vec<bool>)> = Vec::new();
    for (i, block) in blocks.iter().enumerate() {
        if tables.contains_key(&block.end_address) {
            let mut flags = vec![false; block.stmts.len()];
            walk(block, i, &entry, Some(&mut flags));
            unused.push((i, flags));
        }
    }
    for (i, unused) in unused {
        let block = &mut blocks[i];
        let mut unused = unused.into_iter();
        block.stmts.retain(|_| !unused.next().unwrap_or(false));
        // With the table read gone, the selector may still be where it was.
        let Some(table) = tables.get_mut(&block.end_address) else {
            continue;
        };
        let Some((_, value)) = &table.copy else {
            continue;
        };
        let is_copy =
            |s: &IrStmt| matches!(s, IrStmt::Assign { dst, .. } if *dst == table.selector);
        let Some(copy) = block.stmts.iter().rposition(is_copy) else {
            continue;
        };
        let mut sources = BTreeSet::new();
        reads(arch, value, &mut sources);
        let overwritten = block.stmts[copy + 1..].iter().any(|s| match s {
            IrStmt::Assign {
                dst: IrExpr::Reg(name, _),
                ..
            } => sources.contains(&arch.normalize_sub_register(name)),
            IrStmt::Call { .. } | IrStmt::DivRem { .. } | IrStmt::Asm(_) => true,
            _ => false,
        });
        if !overwritten {
            block.stmts.remove(copy);
            table.selector = value.clone();
            table.copy = None;
        }
    }
}

struct Search<'a> {
    code: &'a Code<'a>,
    blocks: &'a [IrBlock],
    at: HashMap<u64, usize>,
    tables: &'a BTreeMap<u64, JumpTable>,
    names: Vec<String>,
    ids: HashMap<String, RegId>,
    /// The low bits (8 or 16) of a number that others were made of.
    parts: Vec<(Index, u32)>,
    part_ids: HashMap<(Index, u32), u32>,
    /// The low bits of a number that were written on their own (`shr cl, 6`),
    /// in the block being run.
    lows: HashMap<(Index, u32), Value>,
    /// Numbers that are another one shifted right, in the block being run: a
    /// check of `x >> 1` is one of `x`.
    shifted: HashMap<Index, (Index, u32)>,
    /// Table entries that were used as a number.
    entries: Vec<Entry>,
    /// Block and statement being run, and unknown results so far.
    place: (u32, u32),
    fresh: u16,
}

/// The switches of a function, by the address of their indirect branch.
/// `tables` are those already known: their targets are followed, and they are
/// only kept if they still hold with every path to them.
pub(crate) fn recover_all(
    code: &Code,
    blocks: &[IrBlock],
    tables: &BTreeMap<u64, JumpTable>,
) -> BTreeMap<u64, JumpTable> {
    let mut out = BTreeMap::new();
    let dispatches = |b: &IrBlock| {
        b.stmts
            .iter()
            .any(|s| matches!(s, IrStmt::IndirectBranch { .. }))
    };
    if blocks.len() > MAX_BLOCKS
        || !blocks.iter().any(dispatches)
        || !code.ctx.is_executable_address(code.range.start)
    {
        return out;
    }
    let mut search = Search {
        code,
        blocks,
        at: blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (b.start_address, i))
            .collect(),
        tables,
        names: Vec::new(),
        ids: HashMap::new(),
        parts: Vec::new(),
        part_ids: HashMap::new(),
        lows: HashMap::new(),
        shifted: HashMap::new(),
        entries: Vec::new(),
        place: (0, 0),
        fresh: 0,
    };
    let Some(states) = search.solve() else {
        return out;
    };
    for (i, block) in blocks.iter().enumerate() {
        if let (true, Some(state)) = (dispatches(block), &states[i]) {
            if let Some(table) = search.dispatch(i, state.clone()) {
                out.insert(table.branch, table);
            }
        }
    }
    out
}

impl Search<'_> {
    /// What is known at the start of each block; `None` when it takes too long.
    fn solve(&mut self) -> Option<Vec<Option<State>>> {
        let n = self.blocks.len();
        let mut into: Vec<BTreeMap<usize, State>> = vec![BTreeMap::new(); n];
        let mut states: Vec<Option<State>> = vec![None; n];
        let empty = |since| State {
            since,
            regs: BTreeMap::new(),
            slots: BTreeMap::new(),
            bounds: Vec::new(),
            choices: Vec::new(),
        };
        let mut budget = n * 16 + 64;
        // Code no known path leads to is left out: the cases of a switch that
        // is not recovered yet. The next round has them.
        states[0] = Some(empty(Since::Start));
        let mut queue = BTreeSet::from([0]);
        while let Some(block) = queue.pop_first() {
            budget = budget.checked_sub(1)?;
            if crate::request::stopped() {
                return None;
            }
            let state = states[block].clone()?;
            let mut edges: BTreeMap<usize, State> = BTreeMap::new();
            for (to, state) in self.run(block, state) {
                match edges.remove(&to) {
                    Some(other) => {
                        let both = self.merge(to, [&other, &state]);
                        edges.insert(to, both);
                    }
                    None => {
                        edges.insert(to, state);
                    }
                }
            }
            for (to, state) in edges {
                into[to].insert(block, state);
                // The entry is also reached from outside.
                let start = empty(Since::Start);
                let outside = (to == 0).then_some(&start);
                let merged = self.merge(to, into[to].values().chain(outside));
                if states[to].as_ref() != Some(&merged) {
                    states[to] = Some(merged);
                    queue.insert(to);
                }
            }
        }
        Some(states)
    }

    fn merge<'s>(&self, block: usize, states: impl IntoIterator<Item = &'s State>) -> State {
        let since = Since::Merge(block as u32);
        let mut states = states.into_iter();
        let mut out = states.next().expect("a merge has an edge").clone();
        for other in states {
            let regs: BTreeSet<RegId> = out.regs.keys().chain(other.regs.keys()).copied().collect();
            let mut merged = BTreeMap::new();
            for reg in regs {
                let (a, b) = (self.register(&out, reg), self.register(other, reg));
                let value = if a == b && a != Value::Unknown {
                    a
                } else {
                    self.unknown_register(since, reg)
                };
                merged.insert(reg, value);
            }
            out.regs = merged;
            if out.since != other.since {
                out.since = since;
            }
            out.slots.retain(|k, v| other.slots.get(k) == Some(v));
            // Checked on every path, though not always by the same branch.
            out.bounds.retain_mut(|b| {
                let same = other.bounds.iter().filter(|o| o.index == b.index);
                let Some(o) = same.min_by_key(|o| o.count) else {
                    return false;
                };
                b.count = b.count.max(o.count);
                b.default = b.default.filter(|d| o.default == Some(*d));
                true
            });
            out.bounds.dedup();
            out.choices.retain(|c| other.choices.contains(c));
        }
        out
    }

    fn id(&mut self, name: &str) -> RegId {
        if let Some(id) = self.ids.get(name) {
            return *id;
        }
        let id = self.names.len() as RegId;
        self.names.push(name.to_string());
        self.ids.insert(name.to_string(), id);
        id
    }

    /// The whole register and how many of its low bits `name` is.
    fn part(&self, name: &str) -> (String, u32) {
        let word = self.word();
        if let Some(saved) = name.strip_prefix(flags::SAVED) {
            return (name.to_string(), self.part(saved).1);
        }
        let whole = self.code.arch.normalize_sub_register(name);
        let bits = match self.code.arch {
            ArchKind::AArch64 if name.starts_with('w') => 32,
            ArchKind::X86_64 | ArchKind::X86_32 if whole != name => match name.as_bytes() {
                [_, b'h'] => return (name.to_string(), 8),
                [b'e', ..] | [b'r', .., b'd'] => 32,
                [_, b'l'] | [_, _, b'l'] | [b'r', .., b'b'] => 8,
                _ => 16,
            },
            _ => word,
        };
        (whole, bits)
    }

    fn word(&self) -> u32 {
        self.code.arch.pointer_type().size_bytes() as u32 * 8
    }

    fn unknown_register(&self, since: Since, reg: RegId) -> Value {
        Value::Index(Index {
            origin: Origin::Register(since, reg),
            add: 0,
            bits: self.word(),
        })
    }

    fn survives_calls(&self, reg: RegId) -> bool {
        let name = self.names[reg as usize].as_str();
        matches!(name, "sp" | "rsp" | "esp") || self.code.arch.is_callee_saved(name)
    }

    fn register(&self, state: &State, reg: RegId) -> Value {
        if let Some(value) = state.regs.get(&reg) {
            return *value;
        }
        let since = if self.survives_calls(reg) {
            Since::Start
        } else {
            state.since
        };
        self.unknown_register(since, reg)
    }

    fn new_unknown(&mut self, bits: u32) -> Value {
        self.fresh += 1;
        let (block, statement) = self.place;
        Value::Index(Index {
            origin: Origin::Statement(block, statement, self.fresh, bits as u8),
            add: 0,
            bits: bits.max(32),
        })
    }

    /// An unknown number below `count`.
    fn bounded(&mut self, state: &mut State, count: u64) -> Value {
        let value = self.new_unknown(64 - (count - 1).leading_zeros());
        if let Value::Index(index) = value {
            state.bounds.push(Bound {
                index,
                count,
                default: None,
            });
        }
        value
    }

    /// How many bits an unknown number can have.
    fn width(&self, origin: Origin) -> u32 {
        match origin {
            Origin::Statement(.., bits) => bits.into(),
            Origin::Part(at) => self.parts[at as usize].1,
            Origin::Entry(at) => self.entries[at as usize].size * 8,
            Origin::Register(..) => self.word(),
        }
    }

    /// An entry as it was read, as a number of its own: a table of structures
    /// can hold the selector of a `switch`.
    fn number(&mut self, entry: Entry) -> Index {
        let entry = Entry {
            scale: 1,
            base: 0,
            ..entry
        };
        let known = self.entries.iter().position(|e| *e == entry);
        let at = known.unwrap_or_else(|| {
            self.entries.push(entry);
            self.entries.len() - 1
        });
        Index {
            origin: Origin::Entry(at as u32),
            add: 0,
            bits: self.word(),
        }
    }

    /// The low bits of a value.
    fn low(&mut self, value: Value, bits: u32) -> Value {
        match value {
            Value::Const(c) => Value::Const(mask(c, bits)),
            Value::Index(i) if i.add == 0 && self.width(i.origin) <= bits => value,
            Value::Index(i) if self.lows.contains_key(&(i, bits)) => self.lows[&(i, bits)],
            Value::Index(i) if bits < 32 => {
                let next = self.parts.len() as u32;
                let at = *self.part_ids.entry((i, bits)).or_insert(next);
                if at == next {
                    self.parts.push((i, bits));
                }
                Value::Index(Index {
                    origin: Origin::Part(at),
                    add: 0,
                    bits: self.word(),
                })
            }
            Value::Index(i) if bits < i.bits => Value::Index(Index {
                add: mask(i.add, bits),
                bits,
                ..i
            }),
            Value::Index(_) => value,
            _ if bits >= self.word() => value,
            Value::Scaled {
                index,
                scale: 1,
                base,
            } if index.bits >= bits && bits >= 32 => Value::Index(Index {
                add: mask(index.add.wrapping_add(base), bits),
                bits,
                ..index
            }),
            // A bounded index does not grow past 32 bits.
            Value::Scaled { base, .. } if bits == 32 && base < 1 << 31 => value,
            Value::Entry(e) if e.scale == 1 && e.base == 0 && !e.signed && e.size * 8 <= bits => {
                value
            }
            _ => Value::Unknown,
        }
    }

    fn add(&self, a: Value, b: Value, bits: u32) -> Value {
        let word = self.word();
        match (a, b) {
            (Value::Const(x), Value::Const(y)) => Value::Const(mask(x.wrapping_add(y), word)),
            (Value::Index(i), Value::Const(c)) | (Value::Const(c), Value::Index(i)) => {
                if bits <= i.bits {
                    Value::Index(Index {
                        add: mask(i.add.wrapping_add(c), i.bits),
                        ..i
                    })
                } else {
                    Value::Scaled {
                        index: i,
                        scale: 1,
                        base: c,
                    }
                }
            }
            (Value::Scaled { index, scale, base }, Value::Const(c))
            | (Value::Const(c), Value::Scaled { index, scale, base }) => {
                match mask(base.wrapping_add(c), word) {
                    0 if scale == 1 => Value::Index(index),
                    base => Value::Scaled { index, scale, base },
                }
            }
            (Value::Entry(e), Value::Const(c)) | (Value::Const(c), Value::Entry(e)) => {
                Value::Entry(Entry {
                    base: mask(e.base.wrapping_add(c), word),
                    ..e
                })
            }
            _ => Value::Unknown,
        }
    }

    fn times(&self, value: Value, by: u64) -> Value {
        let word = self.word();
        match value {
            Value::Const(c) => Value::Const(mask(c.wrapping_mul(by), word)),
            Value::Index(index) if by <= 16 => Value::Scaled {
                index,
                scale: by,
                base: 0,
            },
            Value::Scaled { index, scale, base } if scale.saturating_mul(by) <= 64 => {
                Value::Scaled {
                    index,
                    scale: scale * by,
                    base: mask(base.wrapping_mul(by), word),
                }
            }
            Value::Entry(e) if e.scale.saturating_mul(by) <= 16 => Value::Entry(Entry {
                scale: e.scale * by,
                base: mask(e.base.wrapping_mul(by), word),
                ..e
            }),
            _ => Value::Unknown,
        }
    }

    fn load(&mut self, state: &mut State, ptr: Value, ty: IrType) -> Value {
        let size = ty.size_bytes() as u32;
        let bits = (size * 8).clamp(8, 64);
        match ptr {
            Value::Const(address) if self.code.range.contains(&address) && size <= 8 => {
                // A constant kept in the code, as ARM does.
                match self.read(address, size) {
                    Some(value) => Value::Const(value),
                    None => self.new_unknown(bits),
                }
            }
            Value::Entry(e) if !e.signed && e.size < 8 && e.base != 0 => {
                let index = self.number(e);
                let (scale, base) = (e.scale, e.base);
                self.load(state, Value::Scaled { index, scale, base }, ty)
            }
            Value::Scaled { index, scale, base } if matches!(size, 1 | 2 | 4 | 8) => {
                Value::Entry(Entry {
                    index,
                    table: base,
                    stride: scale,
                    size,
                    signed: false,
                    scale: 1,
                    base: 0,
                })
            }
            Value::Index(at) => {
                let slot = (at.origin, at.add);
                if let Some((stored, value)) = state.slots.get(&slot) {
                    if *stored == size {
                        return *value;
                    }
                }
                let value = self.new_unknown(bits);
                state.slots.insert(slot, (size, value));
                value
            }
            _ => self.new_unknown(bits),
        }
    }

    fn read(&self, address: u64, size: u32) -> Option<u64> {
        let offset = self.code.ctx.vaddr_to_offset(address)? as usize;
        let bytes = self
            .code
            .ctx
            .raw
            .get(offset..offset.checked_add(size as usize)?)?;
        Some(
            bytes
                .iter()
                .rev()
                .fold(0, |value, b| value << 8 | u64::from(*b)),
        )
    }

    fn eval(&mut self, state: &mut State, expr: &IrExpr) -> Value {
        let value = match expr {
            IrExpr::Const(c) => Value::Const(mask(*c, self.word())),
            IrExpr::Reg(name, _) => {
                let (whole, bits) = self.part(name);
                let reg = self.id(&whole);
                let value = self.register(state, reg);
                self.low(value, bits)
            }
            IrExpr::Load { ptr, ty } => {
                let ptr = self.eval(state, ptr);
                self.load(state, ptr, *ty)
            }
            IrExpr::Binary(BinaryOp::ShrS, up, by, _) => {
                self.eval(state, by);
                let extended = match (&**up, &**by) {
                    (IrExpr::Binary(BinaryOp::Shl, value, first, _), IrExpr::Const(n))
                        if **first == IrExpr::Const(*n) && *n < 64 =>
                    {
                        Some((self.eval(state, value), 64 - *n as u32))
                    }
                    _ => {
                        self.eval(state, up);
                        None
                    }
                };
                match extended {
                    // For an index within its bounds the sign is 0.
                    Some((Value::Index(i), bits)) if i.bits <= bits => Value::Index(i),
                    Some((Value::Index(i), bits)) => self.low(Value::Index(i), bits),
                    Some((Value::Entry(e), bits))
                        if e.size * 8 == bits && e.scale == 1 && e.base == 0 =>
                    {
                        Value::Entry(Entry { signed: true, ..e })
                    }
                    _ => Value::Unknown,
                }
            }
            IrExpr::Binary(op, left, right, ty) => {
                let a = self.eval(state, left);
                let b = self.eval(state, right);
                let bits = match ty.size_bytes() as u32 * 8 {
                    0 => self.word(),
                    bits => bits,
                };
                match (op, a, b) {
                    (BinaryOp::Add, ..) => self.add(a, b, bits),
                    (BinaryOp::Sub, _, Value::Const(c)) => {
                        self.add(a, Value::Const(c.wrapping_neg()), bits)
                    }
                    (BinaryOp::Shl, _, Value::Const(c)) if c < 64 => self.times(a, 1 << c),
                    (BinaryOp::Mul, _, Value::Const(c)) => self.times(a, c),
                    // The top bits of a byte are a small number.
                    (BinaryOp::ShrU, Value::Index(i), Value::Const(c))
                        if i.add == 0
                            && (1..9).contains(&(self.width(i.origin) as i64 - c as i64)) =>
                    {
                        let left = self.width(i.origin) - c as u32;
                        self.bounded(state, 1 << left)
                    }
                    (BinaryOp::ShrU, Value::Index(from), Value::Const(c @ 1..=8)) => {
                        let value = self.new_unknown(self.word());
                        if let Value::Index(index) = value {
                            self.shifted.insert(index, (from, c as u32));
                        }
                        value
                    }
                    (BinaryOp::Mul, Value::Const(c), _) => self.times(b, c),
                    (BinaryOp::And, _, Value::Const(c)) | (BinaryOp::And, Value::Const(c), _) => {
                        let other = if matches!(b, Value::Const(_)) { a } else { b };
                        match c {
                            0xff => self.low(other, 8),
                            0xffff => self.low(other, 16),
                            0xffff_ffff => self.low(other, 32),
                            _ if c < MAX_CASES => self.bounded(state, c + 1),
                            _ => Value::Unknown,
                        }
                    }
                    _ => Value::Unknown,
                }
            }
            _ => Value::Unknown,
        };
        if value == Value::Unknown {
            self.new_unknown(self.word())
        } else {
            value
        }
    }

    /// Learn from a branch condition that was true or false. `other` is where
    /// the code goes if not.
    fn learn(&mut self, state: &mut State, cond: &IrExpr, holds: bool, other: Option<u64>) {
        let Some((test, positive)) = self.test(state, cond) else {
            return;
        };
        let past = holds == positive;
        if !past {
            if let Some((from, by)) = self.shifted.get(&test.index) {
                state.bounds.push(Bound {
                    index: *from,
                    count: test.limit.saturating_mul(1 << by),
                    default: other,
                });
            }
            state.bounds.push(Bound {
                index: test.index,
                count: test.limit,
                default: other,
            });
        }
        for choice in std::mem::take(&mut state.choices) {
            if choice.test != test {
                state.choices.push(choice);
            } else if state.regs.get(&choice.reg) == Some(&choice.unknown) {
                let value = choice.values[usize::from(!past)];
                state.regs.insert(choice.reg, value);
            }
        }
    }

    /// The comparison `cond` makes, and whether it is true when `cond` is.
    fn test(&mut self, state: &mut State, cond: &IrExpr) -> Option<(Test, bool)> {
        let (op, left, right) = match cond {
            IrExpr::Unary(UnaryOp::Not, inner, _) => {
                let (test, positive) = self.test(state, inner)?;
                return Some((test, !positive));
            }
            IrExpr::Binary(op, left, right, _) => (*op, left, right),
            _ => return None,
        };
        let (past, positive) = match op {
            BinaryOp::GtU => (1, true),
            BinaryOp::LeU => (1, false),
            BinaryOp::GeU => (0, true),
            BinaryOp::LtU => (0, false),
            _ => return None,
        };
        let IrExpr::Const(limit) = &**right else {
            return None;
        };
        let index = match self.eval(state, left) {
            Value::Index(index) => index,
            Value::Entry(e) if !e.signed && e.size < 8 && (e.scale, e.base) == (1, 0) => {
                self.number(e)
            }
            _ => return None,
        };
        let limit = limit.saturating_add(past);
        Some((Test { index, limit }, positive))
    }

    /// Everything that came from the statement at `place` is out of date once
    /// the statement runs again.
    fn forget(&self, state: &mut State, place: (u32, u32)) {
        let old = |mut o: Origin| loop {
            return match o {
                Origin::Part(at) => {
                    o = self.parts[at as usize].0.origin;
                    continue;
                }
                Origin::Entry(at) => {
                    o = self.entries[at as usize].index.origin;
                    continue;
                }
                Origin::Statement(b, s, ..) => (b, s) == place,
                Origin::Register(Since::Call(b, s), _) => (b, s) == place,
                Origin::Register(..) => false,
            };
        };
        let stale = |v: &Value| match v {
            Value::Index(i) | Value::Scaled { index: i, .. } => old(i.origin),
            Value::Entry(e) => old(e.index.origin),
            _ => false,
        };
        for value in state.regs.values_mut() {
            if stale(value) {
                *value = Value::Unknown;
            }
        }
        state.slots.retain(|(o, _), (_, v)| !old(*o) && !stale(v));
        state.bounds.retain(|b| !old(b.index.origin));
        state
            .choices
            .retain(|c| !old(c.test.index.origin) && !c.values.iter().any(stale));
    }

    /// The effect of a statement that does not branch.
    fn step(&mut self, state: &mut State, place: (u32, u32), stmt: &IrStmt) {
        self.place = place;
        self.fresh = 0;
        self.forget(state, place);
        match stmt {
            IrStmt::Assign {
                dst: IrExpr::Load { ptr, ty },
                src,
            } => self.store(state, ptr, src, *ty),
            IrStmt::Store { ptr, val, ty } => self.store(state, ptr, val, *ty),
            IrStmt::Assign { dst, src } => {
                let choice = match src {
                    IrExpr::Ternary {
                        cond,
                        true_val,
                        false_val,
                        ..
                    } => self.test(state, cond).map(|(test, positive)| {
                        let yes = self.eval(state, true_val);
                        let no = self.eval(state, false_val);
                        (test, if positive { [yes, no] } else { [no, yes] })
                    }),
                    _ => None,
                };
                let value = self.eval(state, src);
                self.assign(state, dst, Some(value));
                let (Some((test, values)), IrExpr::Reg(name, _)) = (choice, dst) else {
                    return;
                };
                let (whole, bits) = self.part(name);
                if bits == self.word() {
                    let reg = self.id(&whole);
                    state.choices.push(Choice {
                        test,
                        reg,
                        unknown: state.regs[&reg],
                        values,
                    });
                }
            }
            IrStmt::DivRem {
                quot_dst, rem_dst, ..
            } => {
                self.assign(state, quot_dst, None);
                self.assign(state, rem_dst, None);
            }
            IrStmt::Call { .. } => {
                let kept: BTreeMap<RegId, Value> = state
                    .regs
                    .iter()
                    .filter(|(reg, _)| self.survives_calls(**reg))
                    .map(|(reg, value)| (*reg, *value))
                    .collect();
                state.regs = kept;
                state.since = Since::Call(place.0, place.1);
                state.slots.retain(|_, (_, v)| matches!(v, Value::Const(_)));
            }
            // An instruction nobody modelled may have written any register it
            // names, and memory. On x86 an address only reads its registers.
            IrStmt::Asm(text) => {
                let x86 = matches!(self.code.arch, ArchKind::X86_64 | ArchKind::X86_32);
                let outside = match (x86, text.split_once('['), text.rsplit_once(']')) {
                    (true, Some((before, _)), Some((_, after))) => format!("{before} {after}"),
                    _ => text.clone(),
                };
                let words = outside.split(|c: char| !c.is_ascii_alphanumeric());
                for word in words.skip(1).filter(|w| !w.is_empty()) {
                    self.assign(state, &IrExpr::reg(word, IrType::Int64), None);
                }
                state.slots.retain(|_, (_, v)| matches!(v, Value::Const(_)));
            }
            _ => {}
        }
    }

    fn assign(&mut self, state: &mut State, dst: &IrExpr, value: Option<Value>) {
        let IrExpr::Reg(name, _) = dst else {
            return;
        };
        let (whole, bits) = self.part(name);
        let reg = self.id(&whole);
        let value = match value {
            Some(value) if bits >= 32 => self.low(value, bits),
            // Writing 8 or 16 bits leaves the rest of the register.
            Some(value) => {
                let low = self.low(value, bits);
                let whole = self.new_unknown(self.word());
                if let (Value::Index(index), Value::Index(_) | Value::Const(_)) = (whole, low) {
                    self.lows.insert((index, bits), low);
                }
                whole
            }
            _ => Value::Unknown,
        };
        let value = match value {
            Value::Unknown => self.new_unknown(bits.max(32)),
            value => value,
        };
        state.regs.insert(reg, value);
    }

    fn store(&mut self, state: &mut State, ptr: &IrExpr, val: &IrExpr, ty: IrType) {
        let value = self.eval(state, val);
        let size = ty.size_bytes() as u32;
        let Value::Index(at) = self.eval(state, ptr) else {
            state.slots.retain(|_, (_, v)| matches!(v, Value::Const(_)));
            return;
        };
        let end = at.add.wrapping_add(size.into());
        state.slots.retain(|(origin, start), (len, v)| {
            if *origin == at.origin {
                let past = start.wrapping_add((*len).into());
                (past.wrapping_sub(at.add) as i64) <= 0 || (end.wrapping_sub(*start) as i64) <= 0
            } else {
                // Another pointer may lead to the same place. The compiler's
                // own copies of constants have no pointer to them.
                matches!(v, Value::Const(_))
            }
        });
        let value = self.low(value, size * 8);
        if value != Value::Unknown {
            state.slots.insert((at.origin, at.add), (size, value));
        }
    }

    /// Runs a block and returns the blocks it leads to.
    fn run(&mut self, block: usize, mut state: State) -> Vec<(usize, State)> {
        self.lows.clear();
        self.shifted.clear();
        let blocks = self.blocks;
        let next = blocks.get(block + 1).map(|b| b.start_address);
        let mut out = Vec::new();
        for (at, stmt) in blocks[block].stmts.iter().enumerate() {
            match stmt {
                IrStmt::Branch { cond, target } => {
                    let to = self.at.get(target).copied();
                    let Some(cond) = cond else {
                        out.extend(to.map(|to| (to, state)));
                        return out;
                    };
                    self.place = (block as u32, at as u32);
                    self.fresh = 0;
                    self.forget(&mut state, self.place);
                    if let Some(to) = to {
                        let mut taken = state.clone();
                        // Behind a conditional return there is no address.
                        let next = next.filter(|_| at + 1 == blocks[block].stmts.len());
                        self.learn(&mut taken, cond, true, next);
                        out.push((to, taken));
                    }
                    self.learn(&mut state, cond, false, Some(*target));
                }
                IrStmt::IndirectBranch { .. } => {
                    let known = self.tables.get(&blocks[block].end_address);
                    for target in known.map(JumpTable::targets).unwrap_or_default() {
                        if let Some(to) = self.at.get(&target) {
                            out.push((*to, state.clone()));
                        }
                    }
                    return out;
                }
                IrStmt::Return(_) | IrStmt::Trap => return out,
                _ => self.step(&mut state, (block as u32, at as u32), stmt),
            }
        }
        if block + 1 < blocks.len() {
            out.push((block + 1, state));
        }
        out
    }

    /// The switch at the end of `block`.
    fn dispatch(&mut self, block: usize, mut state: State) -> Option<JumpTable> {
        self.lows.clear();
        self.shifted.clear();
        let blocks = self.blocks;
        let mut before = Vec::new();
        for (at, stmt) in blocks[block].stmts.iter().enumerate() {
            before.push(state.clone());
            match stmt {
                IrStmt::Branch { cond, target } => {
                    self.place = (block as u32, at as u32);
                    self.fresh = 0;
                    self.learn(&mut state, cond.as_ref()?, false, Some(*target));
                }
                IrStmt::IndirectBranch { target } => {
                    self.place = (block as u32, at as u32);
                    self.fresh = 0;
                    let value = self.eval(&mut state, target);
                    return self.table(&blocks[block], value, &before);
                }
                IrStmt::Return(_) | IrStmt::Trap => return None,
                _ => self.step(&mut state, (block as u32, at as u32), stmt),
            }
        }
        None
    }

    fn table(&self, block: &IrBlock, value: Value, before: &[State]) -> Option<JumpTable> {
        let index = match value {
            Value::Entry(e) => e.index,
            Value::Scaled { index, scale, .. } if scale > 1 => index,
            _ => return None,
        };
        let last = before.last()?;
        let bound = last
            .bounds
            .iter()
            .filter(|b| b.index.origin == index.origin && b.count > 0)
            .min_by_key(|b| (b.count, b.default.is_none()))?;
        if bound.count > MAX_CASES {
            return None;
        }
        let range = &self.code.range;
        let step = match self.code.arch {
            ArchKind::X86_64 | ArchKind::X86_32 => 1,
            ArchKind::Arm32 if self.code.thumb => 2,
            _ => 4,
        };
        let bits = index.bits.min(bound.index.bits);
        let mut targets = Vec::new();
        let mut data: Option<Range<u64>> = None;
        for number in 0..bound.count {
            let at = number.wrapping_sub(bound.index.add).wrapping_add(index.add);
            let at = signed(at, bits) as u64;
            let target = match value {
                Value::Entry(e) => {
                    let place = e.table.wrapping_add(at.wrapping_mul(e.stride));
                    let place = mask(place, self.word());
                    let raw = self.read(place, e.size)?;
                    let end = place.checked_add(e.size.into())?;
                    data = Some(match data {
                        Some(d) => d.start.min(place)..d.end.max(end),
                        None => place..end,
                    });
                    let entry = if e.signed {
                        signed(raw, e.size * 8) as u64
                    } else {
                        raw
                    };
                    e.base.wrapping_add(entry.wrapping_mul(e.scale))
                }
                Value::Scaled { scale, base, .. } => base.wrapping_add(at.wrapping_mul(scale)),
                _ => return None,
            };
            let mut target = mask(target, self.word());
            if self.code.thumb {
                target &= !1;
            }
            if !range.contains(&target) || !(target - range.start).is_multiple_of(step) {
                return None;
            }
            targets.push(target);
        }
        let inline_data = data.filter(|d| d.start < range.end && d.end > range.start);
        if let Some(data) = &inline_data {
            if data.contains(&block.end_address) || targets.iter().any(|t| data.contains(t)) {
                return None;
            }
        }

        // The selector may be gone by the time of the jump: then a copy is made
        // while it is still there.
        let at_branch = before.len() - 1;
        let (at, (register, expr, held)) = (0..before.len())
            .rev()
            .find_map(|at| Some((at, self.selector(&before[at], index, bound.index)?)))?;
        let copied = at != at_branch;
        let cases = targets
            .into_iter()
            .enumerate()
            .map(|(number, target)| {
                let value = (number as u64)
                    .wrapping_sub(bound.index.add)
                    .wrapping_add(held.add);
                (signed(value, held.bits.min(bound.index.bits)), target)
            })
            .collect();
        let selector = if copied {
            IrExpr::reg(SELECTOR_COPY, self.code.arch.pointer_type())
        } else {
            expr.clone()
        };
        Some(JumpTable {
            block_start: block.start_address,
            branch: block.end_address,
            selector,
            selector_reg: register,
            cases,
            default_target: bound.default.filter(|d| range.contains(d)),
            inline_data,
            copy: copied.then_some((at, expr)),
        })
    }

    /// A register that holds the selector: the one with the value the source
    /// has, if it is still there, or one with the value counted from 0.
    fn selector(
        &self,
        state: &State,
        index: Index,
        bound: Index,
    ) -> Option<(String, IrExpr, Index)> {
        let mut held: Vec<(RegId, Value)> = state.regs.iter().map(|(r, v)| (*r, *v)).collect();
        if let Origin::Register(_, reg) = index.origin {
            if !state.regs.contains_key(&reg) {
                held.push((reg, self.register(state, reg)));
            }
        }
        let (reg, value) = held
            .into_iter()
            .filter_map(|(reg, value)| match value {
                Value::Index(i) if i.origin == index.origin => Some((reg, i)),
                Value::Entry(e) => match index.origin {
                    Origin::Entry(at) if self.entries[at as usize] == e => {
                        Some((reg, Index { add: 0, ..index }))
                    }
                    _ => None,
                },
                _ => None,
            })
            .filter(|(reg, _)| {
                let name = self.names[*reg as usize].as_str();
                !name.starts_with(flags::SAVED) && !name.starts_with("push_")
            })
            .min_by_key(|(reg, i)| (i.add != 0, &self.names[*reg as usize]))?;
        let whole = self.names[reg as usize].clone();
        let word = self.word();
        let bits = value.bits.min(bound.bits);
        let (name, expr) = if bits == word {
            let full = IrExpr::reg(&whole, self.code.arch.pointer_type());
            (whole, full)
        } else {
            let name = self.low_word(&whole);
            let expr = IrExpr::reg(&name, IrType::Int32);
            (name, expr)
        };
        Some((name, expr, value))
    }

    /// The name of the low 32 bits of a 64-bit register.
    fn low_word(&self, whole: &str) -> String {
        match self.code.arch {
            ArchKind::AArch64 => whole.replacen('x', "w", 1),
            ArchKind::X86_64 if whole[1..].starts_with(|c: char| c.is_ascii_digit()) => {
                format!("{whole}d")
            }
            ArchKind::X86_64 => whole.replacen('r', "e", 1),
            _ => whole.to_string(),
        }
    }
}
