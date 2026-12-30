//! Where each case block really goes: every path through it is emulated, both
//! sides of each condition included, until the dispatch lands on the next one.

use super::code::Cond;
use super::run::{End, Event, Limits, Machine, Snapshot, Trail};
use super::shape::{Function, Shape};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

const MAX_FORKS: usize = 16;
const MAX_PATHS: usize = 64;
/// Ways into one case block that are each tried.
const MAX_CONTEXTS: usize = 8;
pub(crate) const PATH_STEPS: usize = 20_000;
/// Instructions for a whole function.
pub(crate) const BUDGET: usize = 3_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Target {
    Case(u64),
    Return,
    /// Leaves for good: a call that does not return, a trap.
    Exit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edge {
    One(Target),
    /// One condition decides between two places.
    Two {
        /// The instruction that reads the condition.
        at: u64,
        cond: Option<Cond>,
        yes: Target,
        no: Target,
    },
    /// Several places that no single condition tells apart.
    Several(Vec<Target>),
    Unresolved(String),
}

impl Edge {
    pub fn targets(&self) -> Vec<Target> {
        match self {
            Edge::One(to) => vec![*to],
            Edge::Two { yes, no, .. } => vec![*yes, *no],
            Edge::Several(all) => all.clone(),
            Edge::Unresolved(_) => Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Node {
    /// The start of the case block, or of the function for the way in.
    pub address: u64,
    pub edge: Edge,
    /// The last instruction before the dispatch, on each way out of this case,
    /// and where it then lands.
    pub leaves: BTreeMap<u64, BTreeSet<Target>>,
    /// The dispatcher instructions run after each of those, one list for every
    /// route taken.
    pub(crate) routes: BTreeMap<u64, BTreeSet<Vec<u64>>>,
}

#[derive(Debug, Clone)]
pub struct Recovery {
    /// What every path did, when asked for: the proof that a patch keeps it.
    pub paths: Vec<PathRecord>,
    pub entry: Node,
    /// By address.
    pub cases: Vec<Node>,
    /// Case blocks that nothing was found to lead to.
    pub unreached: Vec<u64>,
    /// Reasons to doubt that this is flattening at all; nothing is patched
    /// while there is one.
    pub doubts: Vec<String>,
    /// Instructions the emulation took.
    pub steps: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathRecord {
    /// The case block the path starts in, and how that block was reached.
    pub node: u64,
    pub context: (u64, Vec<bool>),
    pub choices: Vec<bool>,
    /// The last instruction before the dispatch, and what the dispatch ran.
    pub leaves_by: Option<u64>,
    pub through: Vec<u64>,
    /// The registers holding constants where the path lands.
    pub constants: Vec<(String, u64)>,
    pub end: Option<Target>,
    pub events: Vec<Event>,
}

impl Recovery {
    pub fn confident(&self) -> bool {
        self.doubts.is_empty()
    }
}

struct Explored {
    trails: Vec<Trail>,
    complete: bool,
    /// The state at each case block this one lands on, one for every different
    /// way the conditions went.
    landings: Vec<(u64, Vec<bool>, Snapshot)>,
}

struct Walk<'a> {
    machine: &'a mut Machine,
    function: &'a Function,
    shape: &'a Shape,
    quiet: HashSet<u64>,
    steps: usize,
    budget: usize,
    trace: bool,
    paths: Vec<PathRecord>,
}

impl Walk<'_> {
    fn record(&mut self, node: u64, context: &(u64, Vec<bool>), trails: &[Trail]) {
        if !self.trace {
            return;
        }
        self.paths.extend(trails.iter().map(|t| PathRecord {
            node,
            context: context.clone(),
            choices: t.forks.iter().map(|f| f.taken).collect(),
            leaves_by: t.leaves_by,
            through: t.through.clone(),
            constants: t.constants.clone(),
            end: target_of(&t.end),
            events: t.events.clone(),
        }));
    }

    fn follow(&mut self, from: u64, forced: &[bool]) -> Result<Trail, String> {
        let trail = self.machine.follow(
            self.function,
            self.shape,
            from,
            Limits {
                pinned: &BTreeMap::new(),
                forced,
                stop_at_cases: true,
                trace: self.trace,
                max_steps: PATH_STEPS,
                quiet: &self.quiet,
                seed: 0,
            },
        )?;
        self.steps += trail.steps;
        if self.steps > self.budget {
            return Err("the function needs more emulation than the limit allows".to_string());
        }
        Ok(trail)
    }

    fn run(&mut self, from: u64, start: &Snapshot, forced: &[bool]) -> Result<Trail, String> {
        self.machine.restore(start)?;
        self.follow(from, forced)
    }

    fn explore(&mut self, from: u64, start: &Snapshot) -> Result<Explored, String> {
        let mut out = Explored {
            trails: Vec::new(),
            complete: true,
            landings: Vec::new(),
        };
        let mut work: Vec<Vec<bool>> = vec![Vec::new()];
        while let Some(forced) = work.pop() {
            if out.trails.len() >= MAX_PATHS {
                out.complete = false;
                break;
            }
            crate::request::check()?;
            let trail = self.run(from, start, &forced)?;
            if let End::Case(to) = trail.end {
                let choices: Vec<bool> = trail.forks.iter().map(|f| f.taken).collect();
                let kept = out.landings.iter().filter(|(at, ..)| *at == to).count();
                let new = !out
                    .landings
                    .iter()
                    .any(|(at, c, _)| *at == to && *c == choices);
                if new && kept < MAX_CONTEXTS {
                    out.landings.push((to, choices, self.machine.save()?));
                }
            }
            if trail.forks.len() > MAX_FORKS {
                out.complete = false;
            }
            for i in forced.len()..trail.forks.len().min(MAX_FORKS) {
                let mut other: Vec<bool> = trail.forks[..i].iter().map(|f| f.taken).collect();
                other.push(!trail.forks[i].taken);
                work.push(other);
            }
            out.trails.push(trail);
        }
        Ok(out)
    }
}

fn target_of(end: &End) -> Option<Target> {
    match end {
        End::Case(at) => Some(Target::Case(*at)),
        End::Return => Some(Target::Return),
        End::Exit(_) => Some(Target::Exit),
        End::Stuck(_) => None,
    }
}

const DATA_DRIVEN: &str = "the dispatcher compares a value that comes from data";
const OTHER_STATES: &str = "the next state can hold other values than were seen";

fn classify(explored: &Explored) -> Edge {
    let mut targets = BTreeSet::new();
    for trail in &explored.trails {
        match &trail.end {
            End::Stuck(why) => return Edge::Unresolved(why.clone()),
            end => targets.extend(target_of(end)),
        }
        if trail.data_dispatch {
            return Edge::Unresolved(DATA_DRIVEN.to_string());
        }
        if matches!(trail.end, End::Case(_)) && trail.leaves_by.is_some() && !trail.sets_state {
            return Edge::Unresolved(
                "goes back to the dispatcher without setting the state".to_string(),
            );
        }
        if trail.impure {
            return Edge::Unresolved(
                "other code runs between the dispatcher and the next case block".to_string(),
            );
        }
    }
    if !explored.complete {
        return Edge::Unresolved("too many conditions to follow".to_string());
    }
    let all: Vec<Target> = targets.into_iter().collect();
    match all.as_slice() {
        [] => Edge::Unresolved("no path ends".to_string()),
        [one] => Edge::One(*one),
        [_, _] => decider(&explored.trails).unwrap_or(Edge::Several(all)),
        _ => Edge::Several(all),
    }
}

/// The condition that alone tells two targets apart.
fn decider(trails: &[Trail]) -> Option<Edge> {
    let first = trails.first()?;
    first.forks.iter().find_map(|fork| {
        let mut sides: [BTreeSet<Target>; 2] = Default::default();
        for trail in trails {
            let met = trail.forks.iter().find(|f| f.address == fork.address)?;
            sides[usize::from(met.taken)].extend(target_of(&trail.end));
        }
        let [no, yes] = &sides;
        match (yes.len(), no.len()) {
            (1, 1) if yes != no => Some(Edge::Two {
                at: fork.address,
                cond: fork.cond,
                yes: *yes.first()?,
                no: *no.first()?,
            }),
            _ => None,
        }
    })
}

fn leaves(trails: &[Trail], node: &mut Node) {
    for trail in trails {
        if let (Some(at), Some(to)) = (trail.leaves_by, target_of(&trail.end)) {
            node.leaves.entry(at).or_default().insert(to);
            let routes = node.routes.entry(at).or_default();
            routes.insert(trail.through.clone());
        }
    }
}

/// `quiet` are the instructions whose writes are bookkeeping of the dispatch.
pub(crate) fn recover(
    machine: &mut Machine,
    function: &Function,
    shape: &Shape,
    quiet: HashSet<u64>,
    trace: bool,
    budget: usize,
) -> Result<Recovery, String> {
    let mut walk = Walk {
        machine,
        function,
        shape,
        quiet,
        steps: 0,
        budget,
        trace,
        paths: Vec::new(),
    };
    let mut doubts = Vec::new();
    let mut interpreter = false;

    walk.machine.call(0)?;
    let start = walk.machine.save()?;
    let explored = walk.explore(function.start, &start)?;
    let mut entry = Node {
        address: function.start,
        edge: classify(&explored),
        leaves: BTreeMap::new(),
        routes: BTreeMap::new(),
    };
    leaves(&explored.trails, &mut entry);
    walk.record(function.start, &(0, Vec::new()), &explored.trails);

    // (case, how it was reached, state there)
    let mut queue: VecDeque<(u64, (u64, Vec<bool>), Snapshot)> = explored
        .landings
        .into_iter()
        .map(|(to, choices, snapshot)| (to, (function.start, choices), snapshot))
        .collect();
    let mut nodes: BTreeMap<u64, Node> = BTreeMap::new();
    let mut tried: BTreeMap<u64, BTreeSet<(u64, Vec<bool>)>> = BTreeMap::new();
    while let Some((at, from, snapshot)) = queue.pop_front() {
        let seen = tried.entry(at).or_default();
        if seen.len() >= MAX_CONTEXTS || !seen.insert(from.clone()) {
            continue;
        }
        crate::request::progress(
            nodes.len() as u64,
            shape.cases.len() as u64,
            "following case blocks",
        );
        let explored = walk.explore(at, &snapshot)?;
        walk.record(at, &from, &explored.trails);
        interpreter |= explored.trails.iter().any(|t| t.reads_state_first);
        let edge = classify(&explored);
        let node = nodes.entry(at).or_insert_with(|| Node {
            address: at,
            edge: edge.clone(),
            leaves: BTreeMap::new(),
            routes: BTreeMap::new(),
        });
        let same = match (&node.edge, &edge) {
            (Edge::Unresolved(_), _) => true,
            (old, new) => old.targets() == new.targets(),
        };
        if !same {
            node.edge = Edge::Unresolved("where it goes depends on how it is reached".to_string());
        }
        leaves(&explored.trails, node);
        queue.extend(
            explored
                .landings
                .into_iter()
                .map(|(to, choices, snapshot)| (to, (at, choices), snapshot)),
        );
    }

    if shape.busy {
        doubts.push("the dispatcher does other work as well".to_string());
    }
    if interpreter {
        doubts.push(
            "a case block reads the state value, as the loop of an interpreter does".to_string(),
        );
    }
    let mut cases: Vec<Node> = nodes.into_values().collect();
    // A flattened function never dispatches on data.
    if std::iter::once(&entry)
        .chain(&cases)
        .any(|n| matches!(&n.edge, Edge::Unresolved(why) if why == DATA_DRIVEN))
    {
        doubts.push(DATA_DRIVEN.to_string());
    }
    let unreached: Vec<u64> = shape
        .cases
        .iter()
        .copied()
        .filter(|at| !cases.iter().any(|n| n.address == *at))
        .collect();
    let all_resolved = std::iter::once(&entry)
        .chain(&cases)
        .all(|n| !matches!(n.edge, Edge::Unresolved(_)));
    if all_resolved && !unreached.is_empty() {
        doubts.push(format!(
            "{} case blocks are never reached, so an edge is probably missed",
            unreached.len()
        ));
    }
    if endless_cycle(&cases) {
        doubts.push("case blocks form a loop that nothing ever leaves".to_string());
    }

    // A state decided long before the block that uses it is missed by walking
    // one way at a time: every way out must be able to hold no other state.
    // This comes after the doubts above, which speak of what the walk saw.
    let word = |at| walk.machine.word(at);
    let values = super::values::Values::of(function, &word);
    for node in std::iter::once(&mut entry).chain(&mut cases) {
        crate::request::check()?;
        if matches!(node.edge, Edge::Unresolved(_)) {
            continue;
        }
        let certain = node
            .leaves
            .iter()
            .all(|(&at, to)| values.settled(shape, node.address, at, &node.routes[&at], to.len()));
        if !certain {
            node.edge = Edge::Unresolved(OTHER_STATES.to_string());
        }
    }
    if let Edge::Unresolved(why) = &entry.edge {
        doubts.push(format!(
            "the way into the first case block is unknown: {why}"
        ));
    }
    Ok(Recovery {
        paths: walk.paths,
        entry,
        cases,
        unreached,
        doubts,
        steps: walk.steps,
    })
}

/// Blocks with a single way on that lead back to one another.
fn endless_cycle(cases: &[Node]) -> bool {
    let next: BTreeMap<u64, u64> = cases
        .iter()
        .filter_map(|n| match n.edge {
            Edge::One(Target::Case(to)) => Some((n.address, to)),
            _ => None,
        })
        .collect();
    next.keys().any(|&start| {
        let mut seen = BTreeSet::new();
        let mut at = start;
        while seen.insert(at) {
            match next.get(&at) {
                Some(&to) => at = to,
                None => return false,
            }
        }
        true
    })
}
