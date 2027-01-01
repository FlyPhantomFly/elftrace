//! Turn recovered edges back into jumps, and prove that nothing else changed
//! before anything is written.
//!
//! Only two rewrites are made. A way out of a case block that always lands on
//! the same block becomes a jump there. A tail that picks the next state with a
//! condition becomes a conditional jump and a jump. Everything else is left
//! going through the dispatcher, which still works.

use super::code::{Arch, Cond, Ins, Kind};
use super::recover::{Edge, Node, Recovery, Target, BUDGET};
use super::run::{state_access, writes_place, Access, End, Event, Image, Limits, Machine};
use super::shape::{register, Function, Shape};
use super::{Analysis, Loaded};
use crate::elf_parser::ElfContext;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

/// Runs of the whole function compared before and after, one for each.
const SEEDS: [u64; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 9, 13];
const WHOLE_STEPS: usize = 200_000;

#[derive(Debug, Clone)]
pub struct Patch {
    pub address: u64,
    pub original: Vec<u8>,
    pub patched: Vec<u8>,
    pub before: Vec<String>,
    pub after: Vec<String>,
    /// The case block the way leaves (the function start for the way in).
    pub case: u64,
    pub targets: Vec<u64>,
}

/// A way out that keeps going through the dispatcher.
#[derive(Debug, Clone)]
pub struct Left {
    pub case: u64,
    pub at: Option<u64>,
    pub why: String,
}

pub struct Plan {
    pub analysis: Analysis,
    pub patches: Vec<Patch>,
    pub left: Vec<Left>,
    /// Paths through single case blocks, and runs of the whole function, that
    /// behaved the same on the patched code.
    pub paths_compared: usize,
    pub runs_compared: usize,
}

/// A function that may be patched, as it behaves before any patch.
struct Original {
    image: Image,
    loaded: Loaded,
    shape: Shape,
    quiet: HashSet<u64>,
    machine: Machine,
    recovery: Recovery,
}

fn original(ctx: &ElfContext, address: u64) -> Result<Original, String> {
    let image = Image::load(&ctx.raw)?;
    let loaded = super::load(ctx, &image, address)?;
    let shape = super::shape::find(&loaded.function).ok_or_else(|| {
        format!(
            "{} does not look flattened: no dispatcher that compares one value and leads to case blocks",
            loaded.name
        )
    })?;
    if !shape.is_flattened() {
        return Err(format!(
            "{} has too weak a shape to patch: {} case blocks, {} ways back, dispatcher over {:.0}% of the function",
            loaded.name,
            shape.cases.len(),
            shape.fan_in,
            shape.score * 100.0
        ));
    }
    let quiet = super::quiet(&loaded.function, &shape);
    let mut machine = Machine::new(loaded.function.arch, &image)?;
    let recovery = super::recover::recover(
        &mut machine,
        &loaded.function,
        &shape,
        quiet.clone(),
        true,
        BUDGET,
    )?;
    if !recovery.confident() {
        return Err(format!(
            "not patching {}: {}",
            loaded.name,
            recovery.doubts.join("; ")
        ));
    }
    Ok(Original {
        image,
        loaded,
        shape,
        quiet,
        machine,
        recovery,
    })
}

impl Original {
    /// Apply the changes to a copy and compare it with the original: every
    /// path through every case block, then whole runs of the function.
    fn compare(&mut self, changes: &[(u64, &[u8])]) -> Result<(usize, usize), String> {
        let mut patched = self.image.clone();
        for &(address, bytes) in changes {
            if !patched.write(address, bytes) {
                return Err(format!("{address:#x} is outside the file's segments"));
            }
        }
        let after = reload(&self.loaded, &patched)?;
        let mut checker = Machine::new(after.arch, &patched)?;
        let recovered = super::recover::recover(
            &mut checker,
            &after,
            &self.shape,
            self.quiet.clone(),
            true,
            BUDGET,
        )?;
        let paths = same_paths(&self.recovery, &recovered)?;
        let runs = same_runs(
            (&mut self.machine, &self.loaded.function),
            (&mut checker, &after),
            &self.shape,
            &self.quiet,
            &BTreeMap::new(),
            self.loaded.start,
        )?;
        Ok((paths, runs))
    }
}

/// Whether the function at `address` behaves the same with these bytes changed,
/// by the comparison every plan has to pass: how many paths and runs matched.
pub fn prove(
    ctx: &ElfContext,
    address: u64,
    changes: &[(u64, Vec<u8>)],
) -> Result<(usize, usize), String> {
    let changes: Vec<(u64, &[u8])> = changes.iter().map(|(at, b)| (*at, b.as_slice())).collect();
    original(ctx, address)?.compare(&changes)
}

/// Work out the patches of the function at `address` and prove them on a copy.
/// An error means nothing should be written.
pub fn plan(ctx: &ElfContext, address: u64) -> Result<Plan, String> {
    let mut before = original(ctx, address)?;
    let planner = Planner {
        ctx,
        image: &before.image,
        function: &before.loaded.function,
        shape: &before.shape,
        recovery: &before.recovery,
    };
    let (patches, left) = planner.patches()?;
    if patches.is_empty() {
        let why = left
            .first()
            .map_or("no way out could be rewritten", |l| &l.why);
        return Err(format!("nothing to patch in {}: {why}", before.loaded.name));
    }
    let changes: Vec<(u64, &[u8])> = patches
        .iter()
        .map(|p| (p.address, p.patched.as_slice()))
        .collect();
    let (paths_compared, runs_compared) = before.compare(&changes)?;

    Ok(Plan {
        analysis: Analysis {
            loaded: before.loaded,
            shape: before.shape,
            recovery: before.recovery,
        },
        patches,
        left,
        paths_compared,
        runs_compared,
    })
}

/// Write a proven plan into the session. Each patch is one undo step.
pub fn apply(ctx: &mut ElfContext, plan: &Plan) -> Result<(), String> {
    // The plan speaks of the bytes it saw.
    for patch in &plan.patches {
        let offset =
            ctx.vaddr_to_offset(patch.address)
                .ok_or_else(|| format!("{:#x} is not mapped", patch.address))? as usize;
        if ctx.raw.get(offset..offset + patch.original.len()) != Some(&patch.original[..]) {
            return Err(format!(
                "the bytes at {:#x} changed since the plan was made",
                patch.address
            ));
        }
    }
    for patch in &plan.patches {
        ctx.patch_bytes(patch.address, &patch.patched)?;
    }
    Ok(())
}

/// The function as the patched image has it.
fn reload(loaded: &Loaded, image: &Image) -> Result<Function, String> {
    let arch = loaded.function.arch;
    let bytes = image
        .read(loaded.start, loaded.size as usize)
        .ok_or("the function left its segment")?;
    let code = super::code::decode(arch, bytes, loaded.start)?;
    let mut tables = BTreeMap::new();
    if code.iter().any(|ins| matches!(ins.kind, Kind::Jump(None))) {
        let end = code.last().map_or(loaded.start, |ins| ins.next());
        tables.extend(
            super::table::find(arch, &code, image, loaded.start, end)
                .branches
                .into_iter(),
        );
    }
    let mut function = Function::new(arch, code, loaded.function.noreturn.clone(), &tables)?;
    function.arity = loaded.function.arity.clone();
    Ok(function)
}

fn mismatch(what: &str) -> String {
    format!("the patched code behaves differently ({what}); nothing was changed")
}

/// Every path through every case block must do what it did and land where it
/// landed.
fn same_paths(before: &Recovery, after: &Recovery) -> Result<usize, String> {
    type Key = (u64, (u64, Vec<bool>), Vec<bool>);
    let index = |r: &Recovery| -> BTreeMap<Key, (Option<Target>, Vec<Event>)> {
        r.paths
            .iter()
            .map(|p| {
                (
                    (p.node, p.context.clone(), p.choices.clone()),
                    (p.end, p.events.clone()),
                )
            })
            .collect()
    };
    let (old, new) = (index(before), index(after));
    for (key, was) in &old {
        let now = new
            .get(key)
            .ok_or_else(|| mismatch(&format!("a path from {:#x} is gone", key.0)))?;
        match (was.0, now.0) {
            // A path that could not be finished must at least start the same.
            (None, _) => {
                if !Event::agree(&was.1, &now.1, false) {
                    return Err(mismatch(&format!("what {:#x} does", key.0)));
                }
            }
            _ => {
                if was.0 != now.0 {
                    return Err(mismatch(&format!("where {:#x} goes", key.0)));
                }
                if !Event::agree(&was.1, &now.1, true) {
                    return Err(mismatch(&format!("what {:#x} does", key.0)));
                }
            }
        }
    }
    if new.len() != old.len() {
        return Err(mismatch("there are new paths"));
    }
    Ok(old.len())
}

/// The function run from its start, with several sets of arguments.
pub(super) fn same_runs(
    before: (&mut Machine, &Function),
    after: (&mut Machine, &Function),
    shape: &Shape,
    quiet: &HashSet<u64>,
    pinned: &BTreeMap<u64, bool>,
    start: u64,
) -> Result<usize, String> {
    let run = |machine: &mut Machine, function: &Function, seed: u64| {
        machine.call(seed)?;
        machine.follow(
            function,
            shape,
            start,
            Limits {
                forced: &[],
                pinned,
                stop_at_cases: false,
                trace: true,
                max_steps: WHOLE_STEPS,
                quiet,
                seed,
            },
        )
    };
    let (old_machine, old_function) = before;
    let (new_machine, new_function) = after;
    for seed in SEEDS {
        crate::request::check()?;
        let was = run(old_machine, old_function, seed)?;
        let now = run(new_machine, new_function, seed)?;
        let unfinished = matches!(was.end, End::Stuck(_)) || matches!(now.end, End::Stuck(_));
        // Patched code gets further in the same number of steps.
        if !Event::agree(&was.events, &now.events, !unfinished)
            || (!unfinished && was.end != now.end)
        {
            return Err(mismatch("a run of the whole function"));
        }
    }
    Ok(SEEDS.len())
}

struct Planner<'a> {
    ctx: &'a ElfContext,
    image: &'a Image,
    function: &'a Function,
    shape: &'a Shape,
    recovery: &'a Recovery,
}

impl Planner<'_> {
    fn nodes(&self) -> impl Iterator<Item = &Node> {
        std::iter::once(&self.recovery.entry).chain(&self.recovery.cases)
    }

    /// Instructions a case block can run before it reaches the dispatch.
    fn region(&self, head: u64) -> BTreeSet<u64> {
        let mut seen = BTreeSet::new();
        let mut work: Vec<usize> = self.function.block_at(head).into_iter().collect();
        let mut visited = BTreeSet::new();
        while let Some(b) = work.pop() {
            let block = &self.function.blocks[b];
            if !visited.insert(b) || self.shape.in_dispatch(block.start) {
                continue;
            }
            seen.extend(self.function.instructions(b).iter().map(|i| i.address));
            work.extend(block.succ.iter().copied().filter(|&s| {
                let at = self.function.blocks[s].start;
                at == head || self.shape.cases.binary_search(&at).is_err()
            }));
        }
        seen
    }

    fn patches(&self) -> Result<(Vec<Patch>, Vec<Left>), String> {
        let mut left = Vec::new();
        // Code that a block of unknown behavior can reach may have ways out
        // that were not seen.
        let mut unsure: BTreeSet<u64> = BTreeSet::new();
        for node in self.nodes() {
            if let Edge::Unresolved(why) = &node.edge {
                unsure.extend(self.region(node.address));
                left.push(Left {
                    case: node.address,
                    at: None,
                    why: why.clone(),
                });
            }
        }
        for &head in &self.recovery.unreached {
            unsure.extend(self.region(head));
        }

        // Every way out, with all it was seen to lead to from any block.
        let mut ways: BTreeMap<u64, (BTreeSet<Target>, Vec<&Node>)> = BTreeMap::new();
        for node in self.nodes() {
            for (&at, targets) in &node.leaves {
                let way = ways.entry(at).or_default();
                way.0.extend(targets);
                way.1.push(node);
            }
        }

        let mut patches: Vec<Patch> = Vec::new();
        for (at, (targets, nodes)) in ways {
            let case = nodes[0].address;
            let mut leave = |why: &str| {
                left.push(Left {
                    case,
                    at: Some(at),
                    why: why.to_string(),
                });
            };
            if unsure.contains(&at) {
                leave("shared with a block whose ways out are not all known");
                continue;
            }
            let cases: Vec<u64> = targets
                .iter()
                .filter_map(|t| match t {
                    Target::Case(to) => Some(*to),
                    _ => None,
                })
                .collect();
            if cases.len() != targets.len() {
                leave("does not always lead to a case block");
                continue;
            }
            let made = match cases[..] {
                [to] => self.one_way(at, to),
                [_, _] if nodes.len() == 1 => self.two_ways(at, nodes[0]),
                _ => Err("leads to different blocks depending on how it was reached".to_string()),
            };
            let made = made.and_then(|(from, code)| {
                self.nothing_skipped(from, at, &cases)?;
                Ok((from, code))
            });
            match made {
                Ok((from, code)) => {
                    let patch = self.patch(from, at, code, case, cases)?;
                    if patches
                        .iter()
                        .any(|p| overlaps(p, patch.address, patch.patched.len()))
                    {
                        leave("overlaps another patch");
                    } else {
                        patches.push(patch);
                    }
                }
                Err(why) => leave(&why),
            }
        }
        Ok((patches, left))
    }

    fn patch(
        &self,
        from: u64,
        to: u64,
        mut code: Vec<u8>,
        case: u64,
        targets: Vec<u64>,
    ) -> Result<Patch, String> {
        let last = self.function.instruction(to).ok_or("no instruction")?;
        let length = (last.next() - from) as usize;
        let arch = self.function.arch;
        let nop: &[u8] = match arch {
            Arch::A64 => &[0x1f, 0x20, 0x03, 0xd5],
            Arch::A32 => &[0x00, 0xf0, 0x20, 0xe3],
            Arch::Thumb => &[0x00, 0xbf],
            Arch::X64 | Arch::X86 => &[0x90],
        };
        while code.len() < length {
            code.extend_from_slice(nop);
        }
        if code.len() != length {
            return Err(format!("the patch at {from:#x} does not fit its place"));
        }
        let original = self
            .image
            .read(from, length)
            .ok_or("patch outside the file")?
            .to_vec();
        let text = |bytes: &[u8]| -> Result<Vec<String>, String> {
            Ok(super::code::decode(arch, bytes, from)?
                .iter()
                .map(|i| format!("{} {}", i.mnemonic, i.operands).trim().to_string())
                .collect())
        };
        Ok(Patch {
            address: from,
            before: text(&original)?,
            after: text(&code)?,
            original,
            patched: code,
            case,
            targets,
        })
    }

    /// Whether `ins` only builds the next state or a constant, so that it can
    /// go when the dispatcher is no longer passed.
    fn droppable(&self, ins: &Ins) -> bool {
        let arch = self.function.arch;
        if ins.sets_flags || !matches!(ins.kind, Kind::Other | Kind::Select(_) | Kind::It) {
            return false;
        }
        if writes_place(arch, ins, &self.shape.state) || ins.mnemonic == "nop" {
            return true;
        }
        if ins.kind == Kind::It || matches!(ins.kind, Kind::Select(_)) {
            return true;
        }
        let name = ins.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        let parts = ins.parts();
        let Some(to) = parts.first().and_then(|p| register(arch, p)) else {
            return false;
        };
        if matches!(to.as_str(), "sp" | "rsp" | "pc" | "rbp" | "x29" | "r11") {
            return false;
        }
        // A value moved into a register, from a register, a number or a
        // constant kept beside the code. Whether it is still needed is
        // checked apart.
        name.starts_with("mov") && parts[1..].iter().all(|p| !p.contains('['))
            || name.starts_with("ldr")
                && parts
                    .get(1)
                    .is_some_and(|p| p.contains("[pc") || p.contains("[rip"))
    }

    fn previous_in_block(&self, at: u64) -> Option<&Ins> {
        let i = self.function.index_of(at)?;
        let block = self.function.block_at(at)?;
        let before = i.checked_sub(1)?;
        (before >= self.function.blocks[block].ins.start).then(|| &self.function.code[before])
    }

    /// Registers the instructions from `from` through `to` write.
    fn written(&self, from: u64, to: u64) -> BTreeSet<String> {
        let arch = self.function.arch;
        self.function
            .code
            .iter()
            .filter(|i| i.address >= from && i.address <= to)
            .filter(|i| matches!(i.kind, Kind::Other | Kind::Select(_)))
            .flat_map(|i| {
                let first = i
                    .parts()
                    .first()
                    .and_then(|p| register(arch, p))
                    .filter(|first| writes_place(arch, i, first));
                i.writes.iter().cloned().chain(first)
            })
            .collect()
    }

    /// A jump past the dispatcher also skips whatever else it does on the way:
    /// values it moves between registers, its flags, its own stores. None of
    /// that may be needed where the jump lands.
    fn nothing_skipped(&self, from: u64, at: u64, targets: &[u64]) -> Result<(), String> {
        let arch = self.function.arch;
        let end = self
            .function
            .instruction(at)
            .ok_or("no instruction")?
            .next();
        for &to in targets {
            type Way<'w> = (u64, &'w [u64], &'w [(String, u64)]);
            let ways: BTreeSet<Way> = self
                .recovery
                .paths
                .iter()
                .filter(|p| p.end == Some(Target::Case(to)))
                .filter_map(|p| Some((p.leaves_by?, p.through.as_slice(), p.constants.as_slice())))
                .filter(|(left, ..)| (from..end).contains(left))
                .collect();
            if ways.is_empty() {
                return Err("what the dispatcher does on this way was not seen".to_string());
            }
            for (left, through, constants) in ways {
                let run: Vec<&Ins> = through
                    .iter()
                    .filter_map(|&a| self.function.instruction(a))
                    .collect();
                let block = self.lead_up(left);
                for name in super::effect::changed(self.function, &block, &run) {
                    // A constant in `x8` or `rax` is no pointer to a result
                    // and no count of arguments, and no code passes a state
                    // number on as an argument.
                    let meaningless = constants.iter().any(|(register, value)| {
                        *register == name
                            && (matches!(name.as_str(), "x8" | "rax")
                                || super::effect::state_like(*value))
                    });
                    if self.live(&name, to, meaningless) {
                        return Err(format!("the dispatcher also changes {name} on this way"));
                    }
                }
                if run.iter().any(|i| i.sets_flags) && self.flags_live(to) {
                    return Err("the flags the dispatcher sets are still needed".to_string());
                }
                for ins in &run {
                    let stores = if arch.is_x86() {
                        ins.mnemonic.starts_with("mov")
                            && ins.parts().first().is_some_and(|p| p.contains('['))
                    } else {
                        ins.mnemonic.starts_with("st")
                    };
                    if !stores || writes_place(arch, ins, &self.shape.state) {
                        continue;
                    }
                    let parts = ins.parts();
                    let slot = parts
                        .iter()
                        .find(|p| p.contains('['))
                        .and_then(|p| super::shape::location(arch, p));
                    let read = slot.as_ref().is_none_or(|slot| {
                        self.function.code.iter().any(|i| {
                            !self.shape.in_dispatch(i.address)
                                && state_access(arch, i, slot) == Access::Read
                        })
                    });
                    if read {
                        return Err("the dispatcher stores a value that is used".to_string());
                    }
                }
            }
        }
        Ok(())
    }

    /// The straight run of instructions that ends at `at`.
    fn lead_up(&self, at: u64) -> Vec<&Ins> {
        let Some(mut block) = self.function.block_at(at) else {
            return Vec::new();
        };
        let mut chain = vec![block];
        while let [before] = self.function.blocks[block].pred[..] {
            let there = &self.function.blocks[before];
            if there.succ.len() != 1
                || chain.contains(&before)
                || self.shape.in_dispatch(there.start)
            {
                break;
            }
            chain.push(before);
            block = before;
        }
        chain
            .into_iter()
            .rev()
            .flat_map(|b| {
                let ends_here = self.function.block_at(at) == Some(b);
                self.function
                    .instructions(b)
                    .iter()
                    .filter(move |i| !ends_here || i.address <= at)
            })
            .collect()
    }

    /// Whether the flags `head` is entered with are read before new ones.
    fn flags_live(&self, head: u64) -> bool {
        let mut queue = vec![head];
        let mut seen = BTreeSet::new();
        while let Some(at) = queue.pop() {
            if !seen.insert(at) || self.shape.in_dispatch(at) {
                continue;
            }
            let Some(ins) = self.function.instruction(at) else {
                return true;
            };
            if ins.predicate.is_some()
                || matches!(ins.kind, Kind::Select(_))
                || ["adc", "sbc", "rsc", "ccm"]
                    .iter()
                    .any(|p| ins.mnemonic.starts_with(p))
            {
                return true;
            }
            if ins.sets_flags {
                continue;
            }
            match ins.kind {
                Kind::Call(_) | Kind::Return | Kind::Trap => {}
                Kind::Jump(None) => return true,
                Kind::Jump(Some(to)) => queue.push(to),
                Kind::Test { target } => queue.extend([target, ins.next()]),
                _ => queue.push(ins.next()),
            }
        }
        false
    }

    /// Whether the function at `to` reads `register` before writing it, when
    /// its body is known here. `None` when the callee cannot be read or its
    /// body leaves the question open.
    fn callee_reads(&self, to: u64, register_name: &str) -> Option<bool> {
        let arch = self.function.arch;
        if self.ctx.stub_names().contains_key(&to) {
            return None;
        }
        let range = crate::decompiler::find_function_range(self.ctx, to);
        if range.start != to || range.size == 0 || range.size > 0x2_0000 {
            return None;
        }
        let offset = self.ctx.vaddr_to_offset(to)? as usize;
        let size = (range.size as usize).min(self.ctx.raw.len().checked_sub(offset)?);
        if size == 0 {
            return None;
        }
        let code = super::code::decode(arch, &self.ctx.raw[offset..offset + size], to).ok()?;
        if code.is_empty() {
            return None;
        }
        let at: BTreeMap<u64, usize> = code
            .iter()
            .enumerate()
            .map(|(i, ins)| (ins.address, i))
            .collect();
        let mut queue: VecDeque<u64> = VecDeque::from([to]);
        let mut seen = BTreeSet::new();
        let mut steps = 0usize;
        while let Some(address) = queue.pop_front() {
            if !seen.insert(address) {
                continue;
            }
            steps += 1;
            if steps > 4096 {
                return None;
            }
            let Some(&index) = at.get(&address) else {
                return None;
            };
            let ins = &code[index];
            let (reads, writes) = access(arch, ins, register_name);
            if reads {
                return Some(true);
            }
            if writes && ins.predicate.is_none() {
                continue;
            }
            match ins.kind {
                Kind::Call(Some(target))
                    if arch.is_x86()
                        && target == ins.next()
                        && ins.mnemonic.starts_with("call") =>
                {
                    queue.push_back(ins.next());
                }
                Kind::Call(_) => {
                    // AArch64 passes no argument in x8, so a call only
                    // clobbers it. x86-64 passes the variadic vector count in
                    // AL, so a nested call leaves it open.
                    if arch == Arch::A64 && register_name == "x8" {
                        continue;
                    }
                    return None;
                }
                Kind::Return | Kind::Trap => {}
                Kind::Jump(None) => return None,
                Kind::Jump(Some(target)) => {
                    queue.push_back(target);
                    if ins.predicate.is_some() {
                        queue.push_back(ins.next());
                    }
                }
                Kind::Test { target } => {
                    queue.push_back(target);
                    queue.push_back(ins.next());
                }
                _ => queue.push_back(ins.next()),
            }
        }
        Some(false)
    }

    /// Whether what `register` holds when `head` is entered can still matter.
    /// With `meaningless`, no call is taken to read it as an argument.
    fn live(&self, register_name: &str, head: u64, meaningless: bool) -> bool {
        let arch = self.function.arch;
        let mut queue: VecDeque<(u64, u64)> = VecDeque::from([(head, head)]);
        let mut seen = BTreeSet::new();
        while let Some((node, at)) = queue.pop_front() {
            if !seen.insert((node, at)) {
                continue;
            }
            let Some(ins) = self.function.instruction(at) else {
                return true;
            };
            let (reads, writes) = access(arch, ins, register_name);
            if reads {
                return true;
            }
            if writes && ins.predicate.is_none() {
                continue;
            }
            let mut next = Vec::new();
            match ins.kind {
                Kind::Call(Some(to))
                    if arch.is_x86() && to == ins.next() && ins.mnemonic.starts_with("call") =>
                {
                    // `call next` is a PC read, not a call with arguments.
                    next.push(ins.next());
                }
                Kind::Call(target) => {
                    let passed = self.function.arity.get(&at);
                    let mut known_quiet = false;
                    let special = matches!(
                        (arch, register_name),
                        (Arch::A64, "x8") | (Arch::X64, "rax")
                    );
                    if special && !meaningless {
                        if let Some(to) = target {
                            match self.callee_reads(to, register_name) {
                                Some(true) => return true,
                                Some(false) => {
                                    // A known callee that does not read the
                                    // register; being caller-saved, it is dead.
                                    if !caller_saved(arch, register_name) {
                                        next.push(ins.next());
                                    }
                                    known_quiet = true;
                                }
                                None => {}
                            }
                        }
                    }
                    if !known_quiet
                        && !meaningless
                        && argument(arch, register_name, passed.copied())
                    {
                        return true;
                    }
                    if !caller_saved(arch, register_name) {
                        next.push(ins.next());
                    }
                }
                Kind::Return => {
                    if returns(arch, register_name) {
                        return true;
                    }
                }
                Kind::Trap => {}
                Kind::Jump(None) => return true,
                Kind::Jump(Some(to)) => {
                    next.push(to);
                    if ins.predicate.is_some() {
                        next.push(ins.next());
                    }
                }
                Kind::Test { target } => next.extend([target, ins.next()]),
                _ => next.push(ins.next()),
            }
            for to in next {
                let inside = self.shape.in_dispatch(at);
                // A way out may still go through the dispatcher, or, patched,
                // straight on: a value the dispatcher would overwrite then
                // lasts. Both are followed.
                if inside != self.shape.in_dispatch(to) {
                    let Some(node) = self.nodes().find(|n| n.address == node) else {
                        return true;
                    };
                    // Where its ways out are not known, it may go to any.
                    if matches!(node.edge, Edge::Unresolved(_)) {
                        queue.extend(self.shape.cases.iter().map(|&case| (case, case)));
                    }
                    queue.extend(node.edge.targets().into_iter().filter_map(|t| match t {
                        Target::Case(to) => Some((to, to)),
                        _ => None,
                    }));
                    // Out of the dispatcher, this block only goes where it
                    // was found to go, not to every case of the compare tree.
                    if inside {
                        continue;
                    }
                }
                queue.push_back((node, to));
            }
        }
        false
    }

    /// A way out that always lands on `to`.
    fn one_way(&self, at: u64, to: u64) -> Result<(u64, Vec<u8>), String> {
        let arch = self.function.arch;
        let ins = self.function.instruction(at).ok_or("no instruction")?;
        if let Kind::Jump(Some(old)) = ins.kind {
            if ins.predicate.is_some() {
                if !self.shape.in_dispatch(old) || self.shape.in_dispatch(ins.next()) {
                    return Err("falls into the dispatcher past a conditional jump".to_string());
                }
                let code = jump(arch, ins.predicate, at, to, ins.size as usize)
                    .ok_or("no conditional jump of this size reaches the block")?;
                return Ok((at, code));
            }
            if !self.shape.in_dispatch(old) {
                return Err("jumps somewhere else before the dispatcher".to_string());
            }
        } else if !(ins.predicate.is_none()
            && self.droppable(ins)
            && writes_place(arch, ins, &self.shape.state)
            && self.shape.in_dispatch(ins.next()))
        {
            return Err("runs on into the dispatcher with no jump to change".to_string());
        }

        // Take in the state writes before the jump until the new one fits.
        let mut from = at;
        loop {
            let room = (ins.next() - from) as usize;
            let dropped_at_all = from != at || !matches!(ins.kind, Kind::Jump(_));
            if let Some(code) = jump(arch, None, from, to, room) {
                if dropped_at_all {
                    let registers = self.written(from, at);
                    if let Some(name) = registers.iter().find(|r| self.live(r, to, false)) {
                        return Err(format!("the value of {name} is still needed"));
                    }
                }
                return Ok((from, code));
            }
            match self.previous_in_block(from) {
                Some(before) if before.predicate.is_none() && self.droppable(before) => {
                    from = before.address;
                }
                _ => return Err("no room for a jump that reaches the block".to_string()),
            }
        }
    }

    /// A tail that chooses the next state: `cmp ; csel ; store ; jump`.
    fn two_ways(&self, at: u64, node: &Node) -> Result<(u64, Vec<u8>), String> {
        let arch = self.function.arch;
        let Edge::Two {
            at: chooser,
            cond: Some(cond),
            yes: Target::Case(yes),
            no: Target::Case(no),
        } = node.edge
        else {
            return Err(
                "two blocks, and no single condition on the flags between them".to_string(),
            );
        };
        let chooser_block = self.function.block_at(chooser);
        if chooser > at || chooser_block != self.function.block_at(at) {
            return Err("the condition is decided in another block than the way out".to_string());
        }
        let end = self.function.instruction(at).ok_or("no instruction")?;
        let jumps_out = match end.kind {
            Kind::Jump(Some(to)) if end.predicate.is_none() => {
                if !self.shape.in_dispatch(to) {
                    return Err("jumps somewhere else before the dispatcher".to_string());
                }
                true
            }
            _ => false,
        };
        if !jumps_out && !self.shape.in_dispatch(end.next()) {
            return Err("runs on somewhere else than the dispatcher".to_string());
        }
        for ins in &self.function.code {
            if ins.address < chooser || ins.address > at || (jumps_out && ins.address == at) {
                continue;
            }
            if !self.droppable(ins) {
                return Err(format!(
                    "'{} {}' after the condition has to stay",
                    ins.mnemonic, ins.operands
                ));
            }
        }

        let mut from = chooser;
        // An `it` left behind would govern the new jumps.
        if let Some(before) = self.previous_in_block(from) {
            if before.kind == Kind::It {
                from = before.address;
            }
        }
        loop {
            let room = (end.next() - from) as usize;
            let made = jump(arch, Some(cond), from, yes, room).and_then(|mut first| {
                let at = from + first.len() as u64;
                let second = jump(arch, None, at, no, room - first.len())?;
                first.extend(second);
                Some(first)
            });
            if let Some(code) = made {
                let registers = self.written(from, at);
                if let Some(name) = registers
                    .iter()
                    .find(|r| self.live(r, yes, false) || self.live(r, no, false))
                {
                    return Err(format!("the value of {name} is still needed"));
                }
                return Ok((from, code));
            }
            match self.previous_in_block(from) {
                Some(before) if before.predicate.is_none() && self.droppable(before) => {
                    from = before.address;
                }
                _ => return Err("no room for a conditional jump and a jump".to_string()),
            }
        }
    }
}

fn overlaps(patch: &Patch, address: u64, length: usize) -> bool {
    address < patch.address + patch.patched.len() as u64 && patch.address < address + length as u64
}

/// A jump from `from` to `to` in at most `room` bytes.
pub(super) fn jump(
    arch: Arch,
    cond: Option<Cond>,
    from: u64,
    to: u64,
    room: usize,
) -> Option<Vec<u8>> {
    let name = cond.map(|c| c.name(arch));
    let texts: Vec<String> = match (arch, name) {
        (Arch::A64, None) => vec![format!("b {to:#x}")],
        (Arch::A64, Some(c)) => vec![format!("b.{c} {to:#x}")],
        (Arch::A32, None) => vec![format!("b {to:#x}")],
        (Arch::A32, Some(c)) => vec![format!("b{c} {to:#x}")],
        (Arch::Thumb, None) => vec![format!("b {to:#x}"), format!("b.w {to:#x}")],
        (Arch::Thumb, Some(c)) => vec![format!("b{c} {to:#x}"), format!("b{c}.w {to:#x}")],
        (Arch::X64 | Arch::X86, None) => vec![format!("jmp {to:#x}")],
        (Arch::X64 | Arch::X86, Some(c)) => vec![format!("j{c} {to:#x}")],
    };
    texts.iter().find_map(|text| {
        let bytes =
            crate::patcher::assemble_text(arch.e_machine(), arch == Arch::Thumb, text, from)
                .ok()?;
        // Read it back: a jump to the wrong place must never get through.
        let read = super::code::decode(arch, &bytes, from).ok()?;
        let [ins] = read.as_slice() else {
            return None;
        };
        (bytes.len() <= room && ins.kind == Kind::Jump(Some(to)) && ins.predicate == cond)
            .then_some(bytes)
    })
}

/// Whether an instruction reads the register, and whether it gives it a new
/// value. Where the text does not say, it reads.
pub(super) fn access(arch: Arch, ins: &Ins, name: &str) -> (bool, bool) {
    let parts = ins.parts();
    let mentions = |operand: &str| {
        operand
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| register(arch, word).as_deref() == Some(name))
    };
    if matches!(ins.kind, Kind::Call(_) | Kind::Jump(Some(_)))
        && !parts.iter().any(|p| p.contains('['))
    {
        // `call rax` reads it; a number does not.
        return (parts.iter().any(|p| mentions(p)), false);
    }
    let base = ins.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
    // A register list is read by a push and written by a pop.
    if parts.iter().any(|p| p.starts_with('{')) {
        let listed = parts.iter().any(|p| mentions(p));
        return match base {
            b if b.starts_with("pop") => (false, listed),
            _ => (listed, false),
        };
    }
    // Some instructions read registers their operands do not show.
    let unseen = ins.kind == Kind::Other
        && ins.reads.iter().any(|r| r == name)
        && !parts.iter().any(|p| mentions(p));
    let Some(first) = parts.first() else {
        return (unseen, false);
    };
    let is_first = register(arch, first).as_deref() == Some(name);
    if !is_first {
        // `ldp x0, x1, [sp]` writes its second operand.
        if base == "ldp" && parts.get(1).is_some_and(|p| mentions(p)) {
            return (false, true);
        }
        return (unseen || parts.iter().any(|p| mentions(p)), false);
    }
    let rest = parts[1..].iter().any(|p| mentions(p));
    let only_writes = if arch.is_x86() {
        matches!(
            base,
            "mov" | "movabs" | "movzx" | "movsx" | "movsxd" | "lea" | "pop"
        ) || (base == "xor" && parts.get(1) == Some(first))
    } else {
        matches!(
            base,
            "mov" | "movs" | "movz" | "movn" | "movw" | "mvn" | "adr" | "adrp" | "cset" | "csetm"
        ) || base.starts_with("ldr")
            || base.starts_with("ldu")
            || base == "ldp"
            // Three operands: the destination is not a source.
            || (parts.len() >= 3
                && matches!(
                    base,
                    "add" | "sub" | "and" | "orr" | "eor" | "mul" | "lsl" | "lsr" | "asr" | "csel"
                        | "csinc" | "csinv" | "csneg" | "sdiv" | "udiv"
                ))
    };
    // `imul eax, x, 3` only gives the first operand a value.
    let only_writes = only_writes || (arch.is_x86() && base == "imul" && parts.len() >= 3);
    // `mov al, N` sets the argument count of a variadic call, all it reads.
    if arch == Arch::X64 && base == "mov" && *first == "al" && !rest {
        return (false, true);
    }
    // Sub-registers leave the rest of the register as it was.
    let partial = arch.is_x86() && matches!(first.len(), 2) && !first.starts_with('r');
    let written = !matches!(
        base,
        "cmp" | "cmn" | "tst" | "teq" | "test" | "cbz" | "cbnz" | "tbz" | "tbnz"
    ) && !base.starts_with("st")
        && base != "push";
    (rest || !only_writes || partial, written)
}

/// Whether a call reads the register: one of the `passed` argument registers
/// when the callee is known, any that could be one when it is not.
fn argument(arch: Arch, name: &str, passed: Option<usize>) -> bool {
    let registers: &[&str] = match arch {
        Arch::A64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8"],
        Arch::A32 | Arch::Thumb => &["r0", "r1", "r2", "r3"],
        Arch::X64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9", "rax"],
        Arch::X86 => return passed.is_none() && matches!(name, "rcx" | "rdx"),
    };
    let count = passed.map_or(registers.len(), |n| n.min(registers.len()));
    registers[..count].contains(&name)
}

fn caller_saved(arch: Arch, name: &str) -> bool {
    match arch {
        Arch::A64 => name
            .strip_prefix('x')
            .and_then(|n| n.parse::<u32>().ok())
            .is_some_and(|n| n <= 17 || n == 30),
        Arch::A32 | Arch::Thumb => matches!(name, "r0" | "r1" | "r2" | "r3" | "r12" | "lr"),
        Arch::X64 => matches!(
            name,
            "rax" | "rcx" | "rdx" | "rsi" | "rdi" | "r8" | "r9" | "r10" | "r11"
        ),
        Arch::X86 => matches!(name, "rax" | "rcx" | "rdx"),
    }
}

fn returns(arch: Arch, name: &str) -> bool {
    match arch {
        Arch::A64 => matches!(name, "x0" | "x1"),
        Arch::A32 | Arch::Thumb => matches!(name, "r0" | "r1"),
        Arch::X64 | Arch::X86 => matches!(name, "rax" | "rdx"),
    }
}
