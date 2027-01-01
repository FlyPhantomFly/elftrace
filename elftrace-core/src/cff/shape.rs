//! One function as blocks, and the flattening shape in them: a dispatcher that
//! dominates the body, the tree of compares on the state value below it, and
//! the case blocks that tree leads to.

use super::code::{Arch, Ins, Kind};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

#[derive(Debug, Clone)]
pub struct Block {
    pub start: u64,
    /// Indexes into [`Function::code`].
    pub ins: std::ops::Range<usize>,
    pub succ: Vec<usize>,
    pub pred: Vec<usize>,
}

#[derive(Debug, Clone)]
pub struct Function {
    pub arch: Arch,
    pub start: u64,
    pub end: u64,
    pub code: Vec<Ins>,
    pub blocks: Vec<Block>,
    /// Instruction index by address.
    at: BTreeMap<u64, usize>,
    /// Block index by instruction index.
    block_of: Vec<usize>,
    /// Calls that never come back (`abort`, `__stack_chk_fail`).
    pub noreturn: BTreeSet<u64>,
    /// How many arguments a call passes, where the callee is a known one.
    pub arity: BTreeMap<u64, usize>,
}

impl Function {
    /// `tables` holds the targets of the indirect jumps that go through a
    /// table, by the address of the jump.
    pub fn new(
        arch: Arch,
        code: Vec<Ins>,
        noreturn: BTreeSet<u64>,
        tables: &BTreeMap<u64, Vec<u64>>,
    ) -> Result<Function, String> {
        let (start, end) = match (code.first(), code.last()) {
            (Some(first), Some(last)) => (first.address, last.next()),
            _ => return Err("the function has no code".to_string()),
        };
        let at: BTreeMap<u64, usize> = code
            .iter()
            .enumerate()
            .map(|(i, ins)| (ins.address, i))
            .collect();

        let mut leaders: BTreeSet<usize> = BTreeSet::from([0]);
        for (i, ins) in code.iter().enumerate() {
            let target = match ins.kind {
                Kind::Jump(to) => to,
                Kind::Test { target } => Some(target),
                _ => None,
            };
            if let Some(&to) = target.and_then(|t| at.get(&t)) {
                leaders.insert(to);
            }
            let ends = matches!(
                ins.kind,
                Kind::Jump(_) | Kind::Test { .. } | Kind::Return | Kind::Trap
            ) || noreturn.contains(&ins.address);
            if ends && i + 1 < code.len() {
                leaders.insert(i + 1);
            }
            if let Some(cases) = tables.get(&ins.address) {
                leaders.extend(cases.iter().filter_map(|t| at.get(t).copied()));
            }
        }

        let starts: Vec<usize> = leaders.into_iter().collect();
        let mut blocks: Vec<Block> = starts
            .iter()
            .enumerate()
            .map(|(b, &first)| Block {
                start: code[first].address,
                ins: first..starts.get(b + 1).copied().unwrap_or(code.len()),
                succ: Vec::new(),
                pred: Vec::new(),
            })
            .collect();
        let mut block_of = vec![0; code.len()];
        for (b, block) in blocks.iter().enumerate() {
            for i in block.ins.clone() {
                block_of[i] = b;
            }
        }

        for b in 0..blocks.len() {
            let last = &code[blocks[b].ins.end - 1];
            let to = |address: u64| at.get(&address).map(|&i| block_of[i]);
            let fall = (b + 1 < blocks.len()).then_some(b + 1);
            // What a predicated instruction skips runs on.
            let skipped = last.predicate.and(fall);
            let mut succ: Vec<usize> = match last.kind {
                Kind::Jump(Some(target)) => to(target).into_iter().chain(skipped).collect(),
                Kind::Jump(None) => tables
                    .get(&last.address)
                    .into_iter()
                    .flatten()
                    .filter_map(|&t| to(t))
                    .chain(skipped)
                    .collect(),
                Kind::Test { target } => to(target).into_iter().chain(fall).collect(),
                Kind::Return | Kind::Trap => skipped.into_iter().collect(),
                _ if noreturn.contains(&last.address) => Vec::new(),
                _ => fall.into_iter().collect(),
            };
            succ.sort_unstable();
            succ.dedup();
            blocks[b].succ = succ;
        }
        for b in 0..blocks.len() {
            for s in blocks[b].succ.clone() {
                blocks[s].pred.push(b);
            }
        }

        Ok(Function {
            arch,
            start,
            end,
            code,
            blocks,
            at,
            block_of,
            noreturn,
            arity: BTreeMap::new(),
        })
    }

    pub fn index_of(&self, address: u64) -> Option<usize> {
        self.at.get(&address).copied()
    }

    pub fn instruction(&self, address: u64) -> Option<&Ins> {
        self.index_of(address).map(|i| &self.code[i])
    }

    pub fn block_at(&self, address: u64) -> Option<usize> {
        self.index_of(address).map(|i| self.block_of[i])
    }

    pub fn contains(&self, address: u64) -> bool {
        address >= self.start && address < self.end
    }

    pub fn instructions(&self, block: usize) -> &[Ins] {
        &self.code[self.blocks[block].ins.clone()]
    }
}

/// A register by its widest name, or a memory operand: somewhere the state
/// value can be.
pub fn location(arch: Arch, operand: &str) -> Option<String> {
    let text = operand.trim();
    if text.contains('[') {
        // A write-back form moves the base: the text no longer names one place.
        if text.ends_with('!') {
            return None;
        }
        let from = text.find('[')?;
        let to = text.rfind(']')?;
        if to <= from || to != text.len() - 1 {
            return None;
        }
        let whole = &text[from..=to];
        return Some(match base_and_offset(arch, whole) {
            Some((base, offset)) => slot(arch, &base, offset),
            None => whole.to_string(),
        });
    }
    register(arch, text)
}

/// A memory operand that is a register and a number, however it is written.
pub fn base_and_offset(arch: Arch, operand: &str) -> Option<(String, i64)> {
    let inside = operand.strip_prefix('[')?.strip_suffix(']')?;
    let number = |text: &str| -> Option<i64> {
        let text = text.trim().trim_start_matches('#');
        let (sign, text) = match text.strip_prefix('-') {
            Some(rest) => (-1, rest),
            None => (1, text),
        };
        let value = match text.strip_prefix("0x") {
            Some(hex) => i64::from_str_radix(hex, 16),
            None => text.parse(),
        };
        value.ok()?.checked_mul(sign)
    };
    let (base, offset) = if arch.is_x86() {
        if let Some((base, offset)) = inside.split_once(" + ") {
            (base, number(offset)?)
        } else if let Some((base, offset)) = inside.split_once(" - ") {
            (base, number(offset)?.checked_neg()?)
        } else {
            (inside, 0)
        }
    } else {
        match inside.split_once(", ") {
            Some((base, offset)) if offset.starts_with('#') => (base, number(offset)?),
            Some(_) => return None,
            None => (inside, 0),
        }
    };
    Some((register(arch, base.trim())?, offset))
}

/// The one way a slot is written here.
pub fn slot(arch: Arch, base: &str, offset: i64) -> String {
    match (arch.is_x86(), offset) {
        (_, 0) => format!("[{base}]"),
        (true, _) if offset < 0 => format!("[{base} - {}]", offset.unsigned_abs()),
        (true, _) => format!("[{base} + {offset}]"),
        (false, _) => format!("[{base}, #{offset}]"),
    }
}

pub fn register(arch: Arch, name: &str) -> Option<String> {
    let number = |text: &str, most: u32| text.parse::<u32>().ok().filter(|n| *n <= most);
    match arch {
        Arch::A64 => match name {
            "sp" | "wsp" => Some("sp".to_string()),
            "fp" => Some("x29".to_string()),
            "lr" => Some("x30".to_string()),
            _ => name
                .strip_prefix(['w', 'x'])
                .and_then(|n| number(n, 30))
                .map(|n| format!("x{n}")),
        },
        Arch::A32 | Arch::Thumb => match name {
            "sb" => Some("r9".to_string()),
            "sl" => Some("r10".to_string()),
            "fp" => Some("r11".to_string()),
            "ip" => Some("r12".to_string()),
            "sp" | "lr" | "pc" => Some(name.to_string()),
            _ => name
                .strip_prefix('r')
                .and_then(|n| number(n, 12))
                .map(|n| format!("r{n}")),
        },
        Arch::X64 | Arch::X86 => {
            const NAMES: [[&str; 5]; 8] = [
                ["rax", "eax", "ax", "al", "ah"],
                ["rbx", "ebx", "bx", "bl", "bh"],
                ["rcx", "ecx", "cx", "cl", "ch"],
                ["rdx", "edx", "dx", "dl", "dh"],
                ["rsi", "esi", "si", "sil", "sil"],
                ["rdi", "edi", "di", "dil", "dil"],
                ["rbp", "ebp", "bp", "bpl", "bpl"],
                ["rsp", "esp", "sp", "spl", "spl"],
            ];
            if let Some(row) = NAMES.iter().find(|row| row.contains(&name)) {
                return Some(row[0].to_string());
            }
            name.strip_prefix('r')
                .and_then(|n| number(n.trim_end_matches(['d', 'w', 'b']), 15))
                .filter(|n| *n >= 8)
                .map(|n| format!("r{n}"))
        }
    }
}

/// What an instruction does with values, as far as a compare tree cares.
enum Step<'a> {
    Move {
        to: &'a str,
        from: &'a str,
    },
    /// `movk`, `movt`: builds more of a constant in place.
    Extend,
    Store {
        from: &'a str,
        to: &'a str,
    },
    Math {
        to: &'a str,
        from: Vec<&'a str>,
    },
    Compare(Vec<&'a str>),
    Address {
        to: &'a str,
    },
    Neutral,
    Work,
}

fn step<'a>(arch: Arch, ins: &'a Ins, parts: &[&'a str]) -> Step<'a> {
    let name = ins.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
    if arch.is_x86() {
        return match (name, parts) {
            ("mov" | "movabs" | "movzx" | "movsx" | "movsxd", [to, from]) => {
                if to.contains('[') {
                    Step::Store { from, to }
                } else {
                    Step::Move { to, from }
                }
            }
            ("sub" | "add" | "xor" | "and" | "or", [to, from]) => Step::Math {
                to,
                from: vec![to, from],
            },
            ("cmp" | "test", [a, b]) => Step::Compare(vec![a, b]),
            ("lea", [to, _]) => Step::Address { to },
            ("nop" | "endbr64" | "endbr32", _) => Step::Neutral,
            _ => Step::Work,
        };
    }
    match (name, parts) {
        ("mov" | "movz" | "movn" | "movs" | "movw" | "sxtw" | "uxtw" | "mvn", [to, from, ..]) => {
            Step::Move { to, from }
        }
        ("movk" | "movt", _) => Step::Extend,
        ("ldr" | "ldur" | "ldrsw" | "ldursw" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh", [to, from]) => {
            Step::Move { to, from }
        }
        ("str" | "stur" | "strb" | "strh", [from, to]) => Step::Store { from, to },
        ("cmp" | "cmn" | "tst" | "teq", [a, b, ..]) => Step::Compare(vec![a, b]),
        (
            "sub" | "subs" | "add" | "adds" | "eor" | "eors" | "and" | "ands" | "orr" | "orrs"
            | "lsl" | "lsls" | "lsr" | "lsrs" | "rsb" | "rsbs",
            [to, from @ ..],
        ) => Step::Math {
            to,
            // The two-operand forms also read the destination.
            from: if from.len() == 1 {
                vec![to, from[0]]
            } else {
                from.to_vec()
            },
        },
        ("adr" | "adrp", [to, ..]) => Step::Address { to },
        ("nop" | "it" | "bti" | "yield", _) => Step::Neutral,
        _ if name.starts_with("it") && name[2..].chars().all(|c| c == 't' || c == 'e') => {
            Step::Neutral
        }
        _ => Step::Work,
    }
}

/// Walk a block as part of a compare tree. `holders` are the places that hold
/// the state value or something derived from it, and follows the block's moves.
/// `None` when the block does anything else; `Some(true)` when it compares the
/// state.
fn tree_block(arch: Arch, code: &[Ins], holders: &mut HashSet<String>) -> Option<bool> {
    let mut compares = false;
    for ins in code {
        let parts = ins.parts();
        let holds = |holders: &HashSet<String>, operand: &str| {
            location(arch, operand).is_some_and(|l| holders.contains(&l))
        };
        match ins.kind {
            Kind::Jump(_) | Kind::It => continue,
            Kind::Test { .. } => {
                compares |= parts.first().is_some_and(|p| holds(holders, p));
                continue;
            }
            Kind::Call(_) | Kind::Return | Kind::Select(_) | Kind::Trap => return None,
            // A predicated instruction is a choice of its own, not a compare.
            Kind::Other if ins.predicate.is_some() => return None,
            Kind::Other => {}
        }
        match step(arch, ins, &parts) {
            Step::Move { to, from } => {
                let known = holds(holders, from);
                let to = location(arch, to)?;
                if known {
                    holders.insert(to);
                } else {
                    holders.remove(&to);
                }
            }
            Step::Store { from, to } => {
                // Only the state itself is spilled here; anything else stored
                // is work, or the next state being written.
                if !holds(holders, from) {
                    return None;
                }
                holders.insert(location(arch, to)?);
            }
            Step::Math { to, from } => {
                let known = from.iter().any(|f| holds(holders, f));
                let to = location(arch, to)?;
                if known {
                    holders.insert(to);
                    // `sub eax, K ; je` compares.
                    compares = true;
                } else {
                    holders.remove(&to);
                }
            }
            Step::Compare(operands) => {
                if !operands.iter().any(|o| holds(holders, o)) {
                    return None;
                }
                compares = true;
            }
            Step::Address { to } => {
                holders.remove(&location(arch, to)?);
            }
            Step::Extend | Step::Neutral => {}
            Step::Work => return None,
        }
    }
    Some(compares)
}

/// Where the value the dispatcher compares comes from: the memory slot or
/// register it was last loaded or copied from. For dispatch through a table it
/// is the index the table read uses, followed back through its registers.
fn state_of(function: &Function, chain: &[usize]) -> Option<String> {
    let arch = function.arch;
    let mut origin: BTreeMap<String, String> = BTreeMap::new();
    // Registers whose value came from a table indexed by the state.
    let mut table_sources: BTreeMap<String, String> = BTreeMap::new();
    let from_origin = |origin: &BTreeMap<String, String>, operand: &str| {
        let place = location(arch, operand)?;
        Some(origin.get(&place).cloned().unwrap_or(place))
    };
    let source_of = |origin: &BTreeMap<String, String>, reg: &str| {
        origin.get(reg).cloned().unwrap_or_else(|| reg.to_string())
    };
    for &block in chain {
        for ins in function.instructions(block) {
            let parts = ins.parts();
            if let Kind::Test { .. } = ins.kind {
                return from_origin(&origin, parts.first()?);
            }
            if matches!(ins.kind, Kind::Jump(None)) {
                // A register branch: the table read and its base were added
                // into this register.
                if let Some(first) = parts.first() {
                    if let Some(reg) = register(arch, first).or_else(|| {
                        matches!(arch, Arch::A64 | Arch::A32 | Arch::Thumb)
                            .then(|| location(arch, first))
                            .flatten()
                    }) {
                        if let Some(source) = table_sources.get(&reg) {
                            return Some(source.clone());
                        }
                    }
                }
                // A table read straight through the branch operand.
                if let Some(mem) = &ins.mem {
                    if let Some(index) = &mem.index {
                        return Some(source_of(&origin, index));
                    }
                }
            }
            // A load whose address has an index register: the loaded value
            // came from a table indexed by that register.
            if let Some(mem) = &ins.mem {
                if let Some(index) = &mem.index {
                    if let Step::Move { to, .. } = step(arch, ins, &parts) {
                        if let Some(to) = location(arch, to) {
                            table_sources.insert(to.clone(), source_of(&origin, index));
                            origin.remove(&to);
                            continue;
                        }
                    }
                }
            }
            match step(arch, ins, &parts) {
                Step::Move { to, from } => {
                    let Some(to) = location(arch, to) else {
                        continue;
                    };
                    table_sources.remove(&to);
                    match from_origin(&origin, from) {
                        Some(source) => origin.insert(to, source),
                        None => origin.remove(&to),
                    };
                }
                Step::Store { from, to } => {
                    if let (Some(from), Some(to)) = (from_origin(&origin, from), location(arch, to))
                    {
                        origin.insert(to, from);
                    }
                }
                Step::Compare(operands) => {
                    return operands.iter().find_map(|o| from_origin(&origin, o));
                }
                Step::Math { to, from } => {
                    if ins.mnemonic.starts_with("sub") && !parts.is_empty() {
                        // sub eax, K ; je compares eax itself.
                        if let Some(source) = from.first().and_then(|o| from_origin(&origin, o)) {
                            return Some(source);
                        }
                    }
                    let Some(dest) = location(arch, to) else {
                        continue;
                    };
                    let used_table = from.iter().find_map(|o| {
                        location(arch, o).and_then(|place| table_sources.get(&place).cloned())
                    });
                    if let Some(source) = used_table {
                        table_sources.insert(dest.clone(), source);
                        origin.remove(&dest);
                    } else {
                        table_sources.remove(&dest);
                        if let Some(source) = from.iter().find_map(|o| from_origin(&origin, o)) {
                            origin.insert(dest, source);
                        } else {
                            origin.remove(&dest);
                        }
                    }
                }
                Step::Address { to } => {
                    if let Some(to) = location(arch, to) {
                        origin.remove(&to);
                        table_sources.remove(&to);
                    }
                }
                Step::Extend | Step::Neutral | Step::Work => {}
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct Shape {
    /// The share of the function the flattening covers: its dispatch tree,
    /// its case blocks and what they run before going back, or the blocks the
    /// dispatcher header dominates, whichever is larger.
    pub score: f64,
    /// The share the dispatcher's loop header dominates, which tells a nested
    /// inner dispatcher from the outer one around it.
    pub(crate) dominated: f64,
    pub dispatcher: u64,
    pub predispatcher: u64,
    /// Where the state value lives.
    pub state: String,
    /// The first address of every case block.
    pub cases: Vec<u64>,
    /// The addresses of the instructions of the dispatcher, the compare tree
    /// and the blocks that only lead back into them.
    pub dispatch: BTreeSet<u64>,
    /// How many blocks lead into the pre-dispatcher.
    pub fan_in: usize,
    /// The dispatcher does something besides dispatching, which a jump past it
    /// would lose.
    pub busy: bool,
    /// The dispatch goes through a table of targets and an indirect branch.
    pub indirect: bool,
}

impl Shape {
    /// No dispatcher at all, for running a function that is not flattened.
    pub(crate) fn none() -> Shape {
        Shape {
            score: 0.0,
            dominated: 0.0,
            dispatcher: 0,
            predispatcher: 0,
            state: String::new(),
            cases: Vec::new(),
            dispatch: BTreeSet::new(),
            fan_in: 0,
            busy: false,
            indirect: false,
        }
    }

    /// Enough of the shape to call the function flattened, not only suspect.
    pub fn is_flattened(&self) -> bool {
        self.score >= 0.80 && self.cases.len() >= 3 && self.fan_in >= 3
    }

    pub fn in_dispatch(&self, address: u64) -> bool {
        self.dispatch.contains(&address)
    }
}

/// The targets of back edges, each with the number of blocks it dominates, and
/// how many blocks can be reached at all.
fn headers(function: &Function) -> (Vec<(usize, usize)>, usize) {
    let n = function.blocks.len();
    let succ: Vec<Vec<usize>> = function.blocks.iter().map(|b| b.succ.clone()).collect();
    let pred: Vec<Vec<usize>> = function.blocks.iter().map(|b| b.pred.clone()).collect();
    let tree = crate::decompiler::structuring::dominators::of_edges(&succ, &pred, 0);
    let reachable = (0..n).filter(|&b| tree.reached(b)).count();
    let mut targets: BTreeSet<usize> = BTreeSet::new();
    for u in (0..n).filter(|&b| tree.reached(b)) {
        targets.extend(succ[u].iter().copied().filter(|&h| tree.dominates(h, u)));
    }
    let mut found: Vec<(usize, usize)> = targets
        .into_iter()
        .map(|h| {
            let count = (0..n)
                .filter(|&b| tree.reached(b) && tree.dominates(h, b))
                .count();
            (h, count)
        })
        .collect();
    found.sort_by_key(|&(h, count)| (std::cmp::Reverse(count), h));
    found.truncate(MAX_HEADERS);
    (found, reachable)
}

/// Loop headers tried as the dispatcher, the most dominating first.
const MAX_HEADERS: usize = 32;

/// The compare tree below `dispatcher`, if there is one.
fn below(
    function: &Function,
    dispatcher: usize,
    dominated_score: f64,
    reachable: usize,
) -> Option<Shape> {
    let blocks = &function.blocks;
    let mut pre = dispatcher;
    for &p in &blocks[dispatcher].pred {
        if blocks[p].pred.len() > blocks[pre].pred.len() {
            pre = p;
        }
    }
    // The way from the convergence block into the dispatcher.
    let mut chain = Vec::new();
    if pre != dispatcher {
        chain.push(pre);
    }
    chain.push(dispatcher);
    let state = state_of(function, &chain)?;

    let stub = |b: usize| {
        let code = function.instructions(b);
        code.len() == 1 && code[0].plain_jump().is_some()
    };

    let mut holders: HashSet<String> = HashSet::from([state.clone()]);
    let mut busy = false;
    let mut pc_setup_pending = false;
    for &b in &chain {
        for ins in function.instructions(b) {
            // `call next ; pop reg` reads the program counter on x86; it is
            // an address, not a call whose result is used.
            let pc_setup = function.arch.is_x86()
                && matches!(ins.kind, Kind::Call(Some(to)) if to == ins.next());
            if pc_setup {
                pc_setup_pending = true;
                continue;
            }
            if pc_setup_pending
                && function.arch.is_x86()
                && ins.mnemonic.trim_end_matches(".w").starts_with("pop")
            {
                pc_setup_pending = false;
                continue;
            }
            pc_setup_pending = false;
            // A value that comes out of a call is not a state the case blocks
            // set.
            if matches!(ins.kind, Kind::Call(_)) {
                return None;
            }
            // The pre-dispatcher may also write the state.
            let stores_state = super::run::writes_place(function.arch, ins, &state);
            busy |= tree_block(function.arch, std::slice::from_ref(ins), &mut holders).is_none()
                && !stores_state;
        }
    }

    let mut dispatch: BTreeSet<usize> = chain.iter().copied().collect();
    let mut cases: BTreeSet<usize> = BTreeSet::new();
    let mut queue: VecDeque<(usize, HashSet<String>)> = blocks[dispatcher]
        .succ
        .iter()
        .map(|&s| (s, holders.clone()))
        .collect();
    while let Some((b, mut holders)) = queue.pop_front() {
        if dispatch.contains(&b) || cases.contains(&b) {
            continue;
        }
        // A lone jump only leads on; anything else has to compare the state.
        if !stub(b)
            && tree_block(function.arch, function.instructions(b), &mut holders) != Some(true)
        {
            cases.insert(b);
            continue;
        }
        dispatch.insert(b);
        queue.extend(blocks[b].succ.iter().map(|&s| (s, holders.clone())));
    }
    if cases.len() < 2 {
        return None;
    }
    // Where the arms of a case meet before going back: a jump, or the store of
    // the next state and a jump. Each arm's own end is then its way out.
    let passes_on = |b: usize| {
        blocks[b].succ.len() == 1
            && function.instructions(b).iter().all(|ins| {
                ins.plain_jump().is_some()
                    || ins.mnemonic == "nop"
                    || (state.starts_with('[')
                        && super::run::writes_place(function.arch, ins, &state))
            })
    };
    loop {
        let more: Vec<usize> = (0..blocks.len())
            .filter(|&b| !dispatch.contains(&b) && !cases.contains(&b))
            .filter(|&b| passes_on(b) && dispatch.contains(&blocks[b].succ[0]))
            .collect();
        if more.is_empty() {
            break;
        }
        dispatch.extend(more);
    }

    let indirect = dispatch
        .iter()
        .flat_map(|&b| function.instructions(b))
        .any(|ins| matches!(ins.kind, Kind::Jump(None)));
    // How much of the reachable code belongs to the flattening: the dispatch
    // tree, the case blocks, and what the cases run before going back. A
    // compare tree entered at several points is not dominated by one header,
    // so dominance alone undercounts it.
    let mut covered: BTreeSet<usize> = dispatch
        .iter()
        .copied()
        .chain(cases.iter().copied())
        .collect();
    let mut work: Vec<usize> = cases.iter().copied().collect();
    let mut seen = BTreeSet::new();
    while let Some(b) = work.pop() {
        if !seen.insert(b) || dispatch.contains(&b) {
            continue;
        }
        covered.insert(b);
        work.extend(blocks[b].succ.iter().copied());
    }
    let coverage = covered.len() as f64 / reachable.max(1) as f64;
    let score = dominated_score.max(coverage).min(1.0);
    Some(Shape {
        score,
        dominated: dominated_score,
        dispatcher: blocks[dispatcher].start,
        predispatcher: blocks[pre].start,
        state,
        cases: cases.iter().map(|&b| blocks[b].start).collect(),
        dispatch: dispatch
            .iter()
            .flat_map(|&b| function.instructions(b))
            .map(|ins| ins.address)
            .collect(),
        fan_in: blocks[pre].pred.len(),
        busy,
        indirect,
    })
}

pub fn find(function: &Function) -> Option<Shape> {
    find_all(function).into_iter().next()
}

/// Every loop header that looks like a dispatcher, the one that covers the
/// most cases first. A function can have more than one, nested inside one
/// another.
pub fn find_all(function: &Function) -> Vec<Shape> {
    if function.blocks.len() < 4 {
        return Vec::new();
    }
    let (headers, reachable) = headers(function);
    // A compiler can put a loop of its own around the dispatcher, so the block
    // that dominates most is not always the one the compares hang from.
    let mut found: Vec<Shape> = Vec::new();
    for (header, count) in headers {
        let score = count as f64 / reachable.max(1) as f64;
        if let Some(shape) = below(function, header, score, reachable) {
            if !found
                .iter()
                .any(|s| s.dispatcher == shape.dispatcher && s.state == shape.state)
            {
                found.push(shape);
            }
        }
    }
    // A shape that only sees part of another one's tree (a compare node
    // entered in the middle) is the same flattening. Keep the one that holds
    // the whole of it.
    let contained = |a: &Shape, b: &Shape| -> bool {
        let cases = |s: &Shape| s.cases.iter().copied().collect::<BTreeSet<u64>>();
        let (a_dispatch, a_cases) = (&a.dispatch, cases(a));
        let (b_dispatch, b_cases) = (&b.dispatch, cases(b));
        let b_all: BTreeSet<u64> = b_dispatch
            .iter()
            .copied()
            .chain(b_cases.iter().copied())
            .collect();
        let a_all: BTreeSet<u64> = a_dispatch
            .iter()
            .copied()
            .chain(a_cases.iter().copied())
            .collect();
        a_all != b_all && a_all.is_subset(&b_all)
    };
    let before = found.clone();
    found.retain(|a| !before.iter().any(|b| contained(a, b)));
    found.sort_by(|a, b| {
        b.dominated
            .partial_cmp(&a.dominated)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(b.cases.len().cmp(&a.cases.len()))
            .then(
                b.score
                    .partial_cmp(&a.score)
                    .unwrap_or(std::cmp::Ordering::Equal),
            )
    });
    found
}
