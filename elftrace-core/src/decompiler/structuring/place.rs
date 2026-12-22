//! Places the blocks of a reducible graph into nested C.
//!
//! Each block the entry leads to is placed once. An edge is then either
//! nothing (the target comes next anyway), the target itself (only this edge
//! leads there), or a `break`, `continue` or `goto`. So the text cannot lose a
//! block or run one in the wrong order, whatever the shape of the graph;
//! `equivalence` in the tests below checks that.
//!
//! A block several edges lead to goes after the block that dominates it, which
//! is where an `if` joins again. The block after a loop is chosen among its
//! exits.

use super::cfgraph::CfGraph;
use super::dominators::{dominators, DomTree};
use super::jumptable::JumpTable;
use super::loops::LoopInfo;
use super::regions::negate_condition;
use super::StructuredNode;
use crate::decompiler::ir::{IrBlock, IrExpr, IrStmt};
use std::collections::{HashMap, HashSet};

/// Nesting past which a block is placed at the end and reached by `goto`: a
/// stack overflow would take the whole process down.
const MAX_DEPTH: usize = 200;

/// Code of at most this many statements that ends in a return is copied to
/// where a `goto` would lead to it.
const MAX_COPIED_TAIL: usize = 16;

/// The blocks with branches only at their ends, as [`place`] needs them. The
/// lifter may put a conditional branch and the one after it into one block.
pub(super) fn split(
    blocks: Vec<IrBlock>,
    jump_tables: &mut HashMap<u64, JumpTable>,
) -> Vec<IrBlock> {
    let leaves = |stmt: &IrStmt| {
        matches!(
            stmt,
            IrStmt::Branch { .. } | IrStmt::IndirectBranch { .. } | IrStmt::Return(_)
        )
    };
    let mut out = Vec::with_capacity(blocks.len());
    for mut block in blocks {
        let first = block.start_address;
        let mut part = 0;
        loop {
            let end = block.stmts.iter().position(leaves);
            let rest = match end {
                Some(end) => block.stmts.split_off(end + 1),
                None => Vec::new(),
            };
            let goes_on = matches!(
                block.stmts.last(),
                Some(IrStmt::Branch { cond: Some(_), .. })
            );
            block.id = out.len();
            out.push(block.clone());
            if rest.is_empty() || !goes_on {
                break;
            }
            part += 1;
            // Only the first part is a target. No code has the others' address.
            block.start_address = 1 << 63 | first << 8 | part;
            block.stmts = rest;
        }
        if part > 0 {
            if let Some(table) = jump_tables.remove(&first) {
                jump_tables.insert(block.start_address, table);
            }
        }
    }
    out
}

pub(super) fn place(
    graph: &CfGraph,
    loop_info: &LoopInfo,
    jump_tables: &HashMap<u64, JumpTable>,
) -> Vec<StructuredNode> {
    let n = graph.blocks.len();
    if n == 0 {
        return Vec::new();
    }
    let dom = dominators(graph);
    let order = reverse_post_order(graph);
    let mut rank = vec![usize::MAX; n];
    for (position, &node) in order.iter().enumerate() {
        rank[node] = position;
    }

    let mut forward_edges = vec![0usize; n];
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut own_place = vec![false; n];
    for &node in &order {
        for &to in &graph.succ[node] {
            if !dom.dominates(to, node) {
                forward_edges[to] += 1;
            }
            // `switch` reaches its cases by label.
            if jump_tables.contains_key(&graph.blocks[node].start_address) {
                own_place[to] = true;
            }
        }
        if let Some(parent) = dom.parent(node) {
            children[parent].push(node);
        }
    }
    for (node, edges) in forward_edges.iter().enumerate() {
        own_place[node] |= *edges > 1;
    }

    let mut placer = Placer {
        graph,
        jump_tables,
        dom,
        rank,
        children,
        own_place,
        placed: vec![false; n],
        loops: loop_info
            .loops
            .iter()
            .map(|l| (l.header, &l.nodes))
            .collect(),
        postponed: Vec::new(),
    };
    let mut nodes = placer.region(graph.entry, None, None, false, 0);
    while let Some(node) = placer.postponed.pop() {
        nodes.push(plain_return());
        nodes.extend(placer.region(node, None, None, false, 0));
    }
    // Dropping code nothing leads to can remove the last `goto` to a label.
    loop {
        let mut targets = HashSet::new();
        goto_targets(&nodes, &mut targets);
        let before = targets.len();
        drop_unreachable(&mut nodes, &targets);
        targets.clear();
        goto_targets(&nodes, &mut targets);
        if targets.len() == before {
            break;
        }
    }
    nodes
}

/// Where the innermost loop leads.
#[derive(Clone, Copy)]
struct Loop {
    header: usize,
    after: Option<usize>,
}

enum Edge {
    /// The target comes next.
    Falls,
    /// A statement that goes there.
    Jumps(Vec<StructuredNode>),
    /// The target belongs right here.
    Holds(usize),
}

struct Placer<'a> {
    graph: &'a CfGraph,
    jump_tables: &'a HashMap<u64, JumpTable>,
    dom: DomTree,
    /// Position in reverse post-order; `usize::MAX` when nothing leads there.
    rank: Vec<usize>,
    children: Vec<Vec<usize>>,
    /// More than one edge leads here, or one that needs a label.
    own_place: Vec<bool>,
    placed: Vec<bool>,
    loops: HashMap<usize, &'a HashSet<usize>>,
    postponed: Vec<usize>,
}

impl Placer<'_> {
    /// The code from `node` on. Running off its end leads to `next`, or out of
    /// the function. With `body`, `node` is the header of the loop around it.
    fn region(
        &mut self,
        mut node: usize,
        next: Option<usize>,
        around: Option<Loop>,
        mut body: bool,
        depth: usize,
    ) -> Vec<StructuredNode> {
        let mut out = Vec::new();
        loop {
            if crate::request::stopped() {
                return out;
            }
            self.placed[node] = true;
            if !body {
                out.push(StructuredNode::Label(self.graph.blocks[node].start_address));
                if self.loops.contains_key(&node) {
                    let after = self.after_loop(node, next);
                    if let Some(after) = after {
                        self.placed[after] = true;
                    }
                    let inner = Loop {
                        header: node,
                        after: after.or(next),
                    };
                    let nodes = self.region(node, Some(node), Some(inner), true, depth + 1);
                    out.push(shape_loop(nodes));
                    match after {
                        Some(after) => {
                            node = after;
                            continue;
                        }
                        None => return out,
                    }
                }
            }
            body = false;

            // The joins this block dominates follow it, in execution order.
            let mut joins: Vec<usize> = self.children[node]
                .iter()
                .copied()
                .filter(|&child| self.own_place[child] && !self.placed[child])
                .collect();
            joins.sort_by_key(|&join| self.rank[join]);
            for &join in &joins {
                self.placed[join] = true;
            }
            let then = joins.first().copied().or(next);
            let rest = self.block(node, then, around, depth, &mut out);
            let Some(last) = joins.pop() else {
                match rest {
                    Some(rest) => {
                        node = rest;
                        continue;
                    }
                    None => return out,
                }
            };
            if let Some(rest) = rest {
                out.extend(self.region(rest, then, around, false, depth + 1));
            }
            for (i, &join) in joins.iter().enumerate() {
                let then = joins.get(i + 1).copied().unwrap_or(last);
                out.extend(self.region(join, Some(then), around, false, depth + 1));
            }
            node = last;
        }
    }

    /// One block with its branch. Returns the block to go on with, when the
    /// branch leaves one that needs no nesting.
    fn block(
        &mut self,
        node: usize,
        next: Option<usize>,
        around: Option<Loop>,
        depth: usize,
        out: &mut Vec<StructuredNode>,
    ) -> Option<usize> {
        let graph = self.graph;
        let block = &graph.blocks[node];
        let last = block.stmts.last();
        let keep = |out: &mut Vec<StructuredNode>, count: usize| {
            if count > 0 {
                out.push(StructuredNode::Block(IrBlock {
                    stmts: block.stmts[..count].to_vec(),
                    ..block.clone()
                }));
            }
        };
        let count = block.stmts.len();
        let following = (node + 1 < graph.blocks.len()).then_some(node + 1);
        match last {
            Some(IrStmt::Branch { cond, target }) => {
                keep(out, count - 1);
                let taken = match graph.address_to_idx.get(target) {
                    Some(&taken) => self.edge(node, Some(taken), next, around, depth),
                    // Out of the function: the statement says where to.
                    None => Edge::Jumps(vec![StructuredNode::Block(IrBlock {
                        stmts: vec![IrStmt::Branch {
                            cond: None,
                            target: *target,
                        }],
                        ..block.clone()
                    })]),
                };
                let Some(cond) = cond else {
                    return self.straight(taken, out);
                };
                if following.is_some() && graph.address_to_idx.get(target) == following.as_ref() {
                    return self.straight(taken, out);
                }
                let not_taken = self.edge(node, following, next, around, depth);
                self.branch(cond, taken, not_taken, next, around, depth, out)
            }
            Some(IrStmt::IndirectBranch { .. }) => {
                let Some(table) = self.jump_tables.get(&block.start_address) else {
                    keep(out, count);
                    return None;
                };
                keep(out, count - 1);
                out.push(StructuredNode::Switch {
                    selector: table.selector.clone(),
                    cases: table.cases.clone(),
                    default: table.default_target,
                });
                None
            }
            Some(IrStmt::Return(_)) => {
                keep(out, count);
                None
            }
            _ => {
                keep(out, count);
                let edge = self.edge(node, following, next, around, depth);
                self.straight(edge, out)
            }
        }
    }

    fn straight(&mut self, edge: Edge, out: &mut Vec<StructuredNode>) -> Option<usize> {
        match edge {
            Edge::Falls => None,
            Edge::Jumps(nodes) => {
                out.extend(nodes);
                None
            }
            Edge::Holds(node) => Some(node),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn branch(
        &mut self,
        cond: &IrExpr,
        taken: Edge,
        not_taken: Edge,
        next: Option<usize>,
        around: Option<Loop>,
        depth: usize,
        out: &mut Vec<StructuredNode>,
    ) -> Option<usize> {
        let when = |cond: IrExpr, then: Vec<StructuredNode>| StructuredNode::If {
            cond,
            then,
            otherwise: Vec::new(),
        };
        let not = || negate_condition(cond.clone());
        match (taken, not_taken) {
            (Edge::Falls, Edge::Falls) => None,
            (Edge::Jumps(nodes), other) => {
                out.push(when(cond.clone(), nodes));
                self.straight(other, out)
            }
            (other, Edge::Jumps(nodes)) => {
                out.push(when(not(), nodes));
                self.straight(other, out)
            }
            (Edge::Holds(node), Edge::Falls) => {
                let nodes = self.region(node, next, around, false, depth + 1);
                out.push(when(cond.clone(), nodes));
                None
            }
            (Edge::Falls, Edge::Holds(node)) => {
                let nodes = self.region(node, next, around, false, depth + 1);
                out.push(when(not(), nodes));
                None
            }
            (Edge::Holds(taken), Edge::Holds(not_taken)) => {
                let then = self.region(taken, next, around, false, depth + 1);
                if !falls(&then) {
                    out.push(when(cond.clone(), then));
                    return Some(not_taken);
                }
                let otherwise = self.region(not_taken, next, around, false, depth + 1);
                if !falls(&otherwise) {
                    out.push(when(not(), otherwise));
                    out.extend(then);
                    return None;
                }
                out.push(StructuredNode::If {
                    cond: cond.clone(),
                    then,
                    otherwise,
                });
                None
            }
        }
    }

    fn edge(
        &mut self,
        from: usize,
        to: Option<usize>,
        next: Option<usize>,
        around: Option<Loop>,
        depth: usize,
    ) -> Edge {
        if to == next {
            return Edge::Falls;
        }
        let Some(to) = to else {
            return Edge::Jumps(vec![plain_return()]);
        };
        if let Some(around) = around {
            if to == around.header {
                return Edge::Jumps(vec![StructuredNode::Continue]);
            }
            if Some(to) == around.after {
                return Edge::Jumps(vec![StructuredNode::Break]);
            }
        }
        let block = &self.graph.blocks[to];
        if !self.placed[to] && !self.own_place[to] && self.dom.parent(to) == Some(from) {
            if depth < MAX_DEPTH {
                return Edge::Holds(to);
            }
            self.placed[to] = true;
            self.postponed.push(to);
        } else if let Some(tail) = self.tail(Some(to), &mut MAX_COPIED_TAIL.clone()) {
            return Edge::Jumps(tail);
        }
        Edge::Jumps(vec![StructuredNode::Goto(block.start_address)])
    }

    /// A copy of the code from `node` to the returns it leads to. `None` when
    /// it does not end in returns within the budget.
    fn tail(&self, node: Option<usize>, budget: &mut usize) -> Option<Vec<StructuredNode>> {
        let Some(node) = node else {
            return Some(vec![plain_return()]);
        };
        let block = &self.graph.blocks[node];
        *budget = budget.checked_sub(block.stmts.len().max(1))?;
        let mut stmts = block.stmts.clone();
        let following = (node + 1 < self.graph.blocks.len()).then_some(node + 1);
        let (test, rest) = match stmts.last() {
            Some(IrStmt::Return(_)) => (None, None),
            Some(IrStmt::IndirectBranch { .. }) => return None,
            Some(IrStmt::Branch { cond, target }) => {
                let taken = *self.graph.address_to_idx.get(target)?;
                let split = match cond {
                    Some(cond) => (
                        Some((cond.clone(), self.tail(Some(taken), budget)?)),
                        Some(self.tail(following, budget)?),
                    ),
                    None => (None, Some(self.tail(Some(taken), budget)?)),
                };
                stmts.pop();
                split
            }
            _ => (None, Some(self.tail(following, budget)?)),
        };
        let mut out = Vec::new();
        if !stmts.is_empty() {
            out.push(StructuredNode::Block(IrBlock {
                // The label stays with the block itself.
                start_address: 0,
                stmts,
                ..block.clone()
            }));
        }
        out.extend(test.map(|(cond, then)| StructuredNode::If {
            cond,
            then,
            otherwise: Vec::new(),
        }));
        out.extend(rest.into_iter().flatten());
        Some(out)
    }

    /// The block to place right after a loop: where its own test leads out,
    /// else where the test at its end does. `None` when leaving the loop leads
    /// to `next` anyway, or nothing it leads to belongs to it.
    fn after_loop(&self, header: usize, next: Option<usize>) -> Option<usize> {
        let nodes = self.loops[&header];
        let exits_of = |node: usize| {
            self.graph.succ[node]
                .iter()
                .copied()
                .filter(|to| !nodes.contains(to))
        };
        let mut inside: Vec<usize> = nodes.iter().copied().collect();
        inside.sort_by_key(|&node| self.rank[node]);
        if inside
            .iter()
            .any(|&node| exits_of(node).any(|to| Some(to) == next))
        {
            return None;
        }
        let closes = |node: usize| self.graph.succ[node].contains(&header);
        let returns = |node: usize| {
            matches!(
                self.graph.blocks[node].stmts.last(),
                Some(IrStmt::Return(_))
            )
        };
        inside
            .iter()
            .flat_map(|&node| exits_of(node).map(move |to| (node, to)))
            .filter(|&(_, to)| !self.placed[to] && self.dom.dominates(header, to))
            .min_by_key(|&(node, to)| {
                (
                    node != header,
                    !closes(node),
                    returns(to),
                    usize::MAX - self.rank[to],
                )
            })
            .map(|(_, to)| to)
    }
}

fn plain_return() -> StructuredNode {
    StructuredNode::Block(IrBlock {
        id: 0,
        start_address: 0,
        end_address: 0,
        stmts: vec![IrStmt::Return(None)],
    })
}

fn reverse_post_order(graph: &CfGraph) -> Vec<usize> {
    let mut seen = vec![false; graph.blocks.len()];
    let mut order = Vec::new();
    seen[graph.entry] = true;
    let mut stack = vec![(graph.entry, 0)];
    while let Some((node, at)) = stack.last_mut() {
        match graph.succ[*node].get(*at) {
            Some(&to) => {
                *at += 1;
                if !std::mem::replace(&mut seen[to], true) {
                    stack.push((to, 0));
                }
            }
            None => {
                order.push(*node);
                stack.pop();
            }
        }
    }
    order.reverse();
    order
}

/// An endless loop, or one with its test at the top or the bottom.
fn shape_loop(mut body: Vec<StructuredNode>) -> StructuredNode {
    let forever = IrExpr::Const(1);
    if let Some(StructuredNode::If {
        cond,
        then,
        otherwise,
    }) = body.first()
    {
        if otherwise.is_empty() && matches!(then[..], [StructuredNode::Break]) {
            let cond = negate_condition(cond.clone());
            body.remove(0);
            return StructuredNode::While { cond, body };
        }
    }
    // `continue` in a do-while goes to the test, so there may be no other.
    let test = |node: Option<&StructuredNode>| match node {
        Some(StructuredNode::If {
            cond,
            then,
            otherwise,
        }) if otherwise.is_empty() => match then[..] {
            [StructuredNode::Break] => Some((cond.clone(), true)),
            [StructuredNode::Continue] => Some((cond.clone(), false)),
            _ => None,
        },
        _ => None,
    };
    let count = body.len();
    let ends_with_break = matches!(body.last(), Some(StructuredNode::Break));
    let (cut, cond) = match test(body.last()) {
        Some((cond, true)) => (1, Some(negate_condition(cond))),
        _ if ends_with_break && count >= 2 => match test(body.get(count - 2)) {
            Some((cond, false)) => (2, Some(cond)),
            _ => (0, None),
        },
        _ => (0, None),
    };
    if let Some(cond) = cond {
        if !continues(&body[..count - cut]) {
            body.truncate(count - cut);
            return StructuredNode::DoWhile { cond, body };
        }
    }
    StructuredNode::While {
        cond: forever,
        body,
    }
}

/// True when a `continue` in `nodes` belongs to the loop around them.
fn continues(nodes: &[StructuredNode]) -> bool {
    nodes.iter().any(|node| match node {
        StructuredNode::Continue => true,
        StructuredNode::If {
            then, otherwise, ..
        } => continues(then) || continues(otherwise),
        _ => false,
    })
}

fn breaks(nodes: &[StructuredNode]) -> bool {
    nodes.iter().any(|node| match node {
        StructuredNode::Break => true,
        StructuredNode::If {
            then, otherwise, ..
        } => breaks(then) || breaks(otherwise),
        _ => false,
    })
}

/// True when control can run off the end of `nodes`.
pub(super) fn falls(nodes: &[StructuredNode]) -> bool {
    match nodes.last() {
        Some(
            StructuredNode::Goto(_)
            | StructuredNode::Break
            | StructuredNode::Continue
            | StructuredNode::Return(_),
        ) => false,
        Some(StructuredNode::Block(block)) => !matches!(
            block.stmts.last(),
            Some(
                IrStmt::Return(_)
                    | IrStmt::IndirectBranch { .. }
                    | IrStmt::Branch { cond: None, .. }
            )
        ),
        Some(StructuredNode::If {
            then, otherwise, ..
        }) => falls(then) || falls(otherwise),
        Some(StructuredNode::While { cond, body }) => *cond != IrExpr::Const(1) || breaks(body),
        _ => true,
    }
}

fn goto_targets(nodes: &[StructuredNode], out: &mut HashSet<u64>) {
    for node in nodes {
        match node {
            StructuredNode::Goto(target) => {
                out.insert(*target);
            }
            StructuredNode::If {
                then, otherwise, ..
            } => {
                goto_targets(then, out);
                goto_targets(otherwise, out);
            }
            StructuredNode::While { body, .. } | StructuredNode::DoWhile { body, .. } => {
                goto_targets(body, out)
            }
            StructuredNode::Switch { cases, default, .. } => {
                out.extend(cases.iter().map(|(_, target)| *target));
                out.extend(*default);
            }
            _ => {}
        }
    }
}

/// Remove labels nothing goes to, and code behind a statement that never
/// passes control on.
fn drop_unreachable(nodes: &mut Vec<StructuredNode>, targets: &HashSet<u64>) {
    let mut reached = true;
    let mut kept: Vec<StructuredNode> = Vec::with_capacity(nodes.len());
    for mut node in nodes.drain(..) {
        if let StructuredNode::Label(address) = &node {
            if !targets.contains(address) {
                continue;
            }
        } else if !reached {
            let mut inside = HashSet::new();
            labels(std::slice::from_ref(&node), &mut inside);
            if inside.is_disjoint(targets) {
                continue;
            }
        }
        match &mut node {
            StructuredNode::If {
                then, otherwise, ..
            } => {
                drop_unreachable(then, targets);
                drop_unreachable(otherwise, targets);
            }
            StructuredNode::While { body, .. } | StructuredNode::DoWhile { body, .. } => {
                drop_unreachable(body, targets);
            }
            _ => {}
        }
        kept.push(node);
        reached = falls(&kept);
    }
    *nodes = kept;
}

fn labels(nodes: &[StructuredNode], out: &mut HashSet<u64>) {
    for node in nodes {
        match node {
            StructuredNode::Label(address) => {
                out.insert(*address);
            }
            StructuredNode::If {
                then, otherwise, ..
            } => {
                labels(then, out);
                labels(otherwise, out);
            }
            StructuredNode::While { body, .. } | StructuredNode::DoWhile { body, .. } => {
                labels(body, out)
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::loops::detect_loops;
    use super::*;
    use crate::decompiler::ir::{BinaryOp, IrType, UnaryOp};

    /// A condition without the `!` before it, and whether it holds as it stands.
    fn signed(cond: &IrExpr) -> (&IrExpr, bool) {
        match cond {
            IrExpr::Unary(UnaryOp::Not, inner, _) => {
                let (inner, sign) = signed(inner);
                (inner, !sign)
            }
            other => (other, true),
        }
    }

    /// Whether two conditions are the same (`true`) or opposite; else `None`.
    fn same_test(c: &IrExpr, d: &IrExpr) -> Option<bool> {
        let ((c, c_sign), (d, d_sign)) = (signed(c), signed(d));
        if c == d {
            Some(c_sign == d_sign)
        } else {
            (negate_condition(c.clone()) == *d).then_some(c_sign != d_sign)
        }
    }

    /// One step of a program, with the positions it leads to.
    #[derive(Debug)]
    enum Step<'a> {
        Do(&'a IrStmt),
        If(&'a IrExpr, usize, usize),
        Go(usize),
        Switch(Vec<(i64, usize)>, Option<usize>),
        End,
    }

    fn graph_steps<'a>(graph: &'a CfGraph, tables: &HashMap<u64, JumpTable>) -> Vec<Step<'a>> {
        let mut starts = Vec::new();
        let mut at = 0;
        for block in &graph.blocks {
            starts.push(at);
            at += block.stmts.len() + 1;
        }
        let end = at;
        let position = |address: &u64| {
            graph
                .address_to_idx
                .get(address)
                .map(|&index| starts[index])
        };
        let mut steps = Vec::new();
        for block in &graph.blocks {
            for stmt in &block.stmts {
                let next = steps.len() + 1;
                steps.push(match stmt {
                    IrStmt::Branch { cond, target } => match (cond, position(target)) {
                        (Some(cond), Some(to)) => Step::If(cond, to, next),
                        (None, Some(to)) => Step::Go(to),
                        _ => Step::Do(stmt),
                    },
                    IrStmt::IndirectBranch { .. } if tables.contains_key(&block.start_address) => {
                        let table = &tables[&block.start_address];
                        Step::Switch(
                            table
                                .cases
                                .iter()
                                .map(|(value, to)| (*value, position(to).unwrap()))
                                .collect(),
                            table.default_target.map(|to| position(&to).unwrap()),
                        )
                    }
                    _ => Step::Do(stmt),
                });
            }
            steps.push(Step::Go(steps.len() + 1));
        }
        assert_eq!(steps.len(), end);
        steps.push(Step::End);
        steps
    }

    struct Lower<'a> {
        steps: Vec<Step<'a>>,
        labels: HashMap<u64, usize>,
        gotos: Vec<(usize, u64)>,
    }

    impl<'a> Lower<'a> {
        fn list(&mut self, nodes: &'a [StructuredNode], around: Option<(usize, usize)>) {
            for node in nodes {
                match node {
                    StructuredNode::Block(block) => {
                        self.steps.extend(block.stmts.iter().map(Step::Do))
                    }
                    StructuredNode::Label(address) => {
                        let twice = self.labels.insert(*address, self.steps.len());
                        assert!(twice.is_none(), "label {address:#x} twice");
                    }
                    StructuredNode::Goto(target) => {
                        self.gotos.push((self.steps.len(), *target));
                        self.steps.push(Step::End);
                    }
                    StructuredNode::Break => self.steps.push(Step::Go(around.unwrap().1)),
                    StructuredNode::Continue => self.steps.push(Step::Go(around.unwrap().0)),
                    StructuredNode::If {
                        cond,
                        then,
                        otherwise,
                    } => {
                        let test = self.steps.len();
                        self.steps.push(Step::End);
                        self.list(then, around);
                        let skip = self.steps.len();
                        self.steps.push(Step::End);
                        self.list(otherwise, around);
                        self.steps[test] = Step::If(cond, test + 1, skip + 1);
                        self.steps[skip] = Step::Go(self.steps.len());
                    }
                    StructuredNode::While { cond, body } => {
                        // test, exit, body, back
                        let test = self.steps.len();
                        self.steps.push(match cond {
                            IrExpr::Const(1) => Step::Go(test + 2),
                            cond => Step::If(cond, test + 2, test + 1),
                        });
                        self.steps.push(Step::End);
                        self.list(body, Some((test, test + 1)));
                        self.steps.push(Step::Go(test));
                        self.steps[test + 1] = Step::Go(self.steps.len());
                    }
                    StructuredNode::DoWhile { cond, body } => {
                        // over, test, exit, body, back
                        let over = self.steps.len();
                        self.steps.push(Step::Go(over + 3));
                        self.steps.push(Step::If(cond, over + 3, over + 2));
                        self.steps.push(Step::End);
                        self.list(body, Some((over + 1, over + 2)));
                        self.steps.push(Step::Go(over + 1));
                        self.steps[over + 2] = Step::Go(self.steps.len());
                    }
                    StructuredNode::Switch { cases, default, .. } => {
                        let switch = self.steps.len();
                        // One jump per case, resolved like any other `goto`.
                        self.steps.push(Step::Switch(
                            cases
                                .iter()
                                .enumerate()
                                .map(|(i, (value, _))| (*value, switch + 1 + i))
                                .collect(),
                            default.map(|_| switch + 1 + cases.len()),
                        ));
                        let targets = cases.iter().map(|(_, target)| *target).chain(*default);
                        for target in targets {
                            self.gotos.push((self.steps.len(), target));
                            self.steps.push(Step::End);
                        }
                    }
                    StructuredNode::Return(_) => unreachable!("never placed"),
                }
            }
        }
    }

    /// Proves that the nodes do the same as the graph: from the start on, both
    /// take the same steps, and every branch leads to positions of which the
    /// same is true.
    fn equivalence(graph: &CfGraph, tables: &HashMap<u64, JumpTable>, nodes: &[StructuredNode]) {
        let a = graph_steps(graph, tables);
        let mut lower = Lower {
            steps: Vec::new(),
            labels: HashMap::new(),
            gotos: Vec::new(),
        };
        lower.list(nodes, None);
        for (step, target) in std::mem::take(&mut lower.gotos) {
            let to = *lower
                .labels
                .get(&target)
                .unwrap_or_else(|| panic!("goto {target:#x} without a label"));
            lower.steps[step] = Step::Go(to);
        }
        lower.steps.push(Step::End);
        let b = lower.steps;

        // `None` for an endless loop without a statement.
        let settle = |steps: &[Step], mut at: usize| {
            for _ in 0..=steps.len() {
                match steps[at] {
                    Step::Go(to) => at = to,
                    _ => return Some(at),
                }
            }
            None
        };
        let mut seen = HashSet::new();
        let mut work = vec![(0, 0)];
        while let Some((x, y)) = work.pop() {
            let (x, y) = match (settle(&a, x), settle(&b, y)) {
                (Some(x), Some(y)) => (x, y),
                (None, None) => continue,
                // The loop does nothing but test: the test is not written.
                (Some(x), None) if matches!(a[x], Step::If(..)) => {
                    if let (true, Step::If(_, yes, no)) = (seen.insert((x, usize::MAX)), &a[x]) {
                        work.push((*yes, y));
                        work.push((*no, y));
                    }
                    continue;
                }
                other => panic!("one side hangs: {other:?}"),
            };
            if !seen.insert((x, y)) {
                continue;
            }
            match (&a[x], &b[y]) {
                (Step::End, Step::End) => {}
                (Step::End, Step::Do(IrStmt::Return(None))) => {}
                (Step::Do(p), Step::Do(q)) => {
                    assert_eq!(p, q, "at {x} and {y}");
                    if !matches!(
                        p,
                        IrStmt::Return(_)
                            | IrStmt::IndirectBranch { .. }
                            | IrStmt::Branch { cond: None, .. }
                    ) {
                        work.push((x + 1, y + 1));
                    }
                }
                // A conditional branch out of the function.
                (
                    Step::Do(IrStmt::Branch {
                        cond: Some(c),
                        target,
                    }),
                    Step::If(d, yes, no),
                ) => {
                    assert_eq!(c, *d);
                    let out = &b[settle(&b, *yes).unwrap()];
                    assert!(
                        matches!(out, Step::Do(IrStmt::Branch { cond: None, target: t }) if t == target)
                    );
                    work.push((x + 1, *no));
                }
                // Both ways lead to the same place: no `if` is written.
                (Step::If(c, yes, no), step)
                    if settle(&a, *yes) == settle(&a, *no)
                        && !matches!(step, Step::If(d, ..) if same_test(c, d).is_some()) =>
                {
                    work.push((*yes, y));
                }
                (Step::If(c, yes, no), Step::If(d, then, otherwise)) => {
                    let same = same_test(c, d)
                        .unwrap_or_else(|| panic!("at {x} and {y}: {c:?} against {d:?}"));
                    let (then, otherwise) = if same {
                        (*then, *otherwise)
                    } else {
                        (*otherwise, *then)
                    };
                    work.push((*yes, then));
                    work.push((*no, otherwise));
                }
                (Step::Switch(p, p_default), Step::Switch(q, q_default)) => {
                    assert_eq!(p.len(), q.len());
                    for ((v, to), (w, there)) in p.iter().zip(q) {
                        assert_eq!(v, w);
                        work.push((*to, *there));
                    }
                    if let (Some(to), Some(there)) = (p_default, q_default) {
                        work.push((*to, *there));
                    }
                }
                (p, q) => panic!("at {x} and {y}: {p:?} against {q:?}"),
            }
        }
    }

    fn random_graph(seed: &mut u64, size: usize) -> CfGraph {
        let mut random = |bound: usize| {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            (*seed % bound as u64) as usize
        };
        let blocks = (0..size)
            .map(|i| {
                let address = (i as u64 + 1) * 16;
                // Mostly short jumps, as compilers make them.
                let target = |random: &mut dyn FnMut(usize) -> usize| {
                    let to = if random(3) == 0 {
                        random(size)
                    } else {
                        (i + random(6)).saturating_sub(2).min(size - 1)
                    };
                    (to as u64 + 1) * 16
                };
                let mut stmts = Vec::new();
                for part in 0..random(3) {
                    stmts.push(IrStmt::Comment(format!("{i}.{part}")));
                }
                match random(8) {
                    0 => stmts.push(IrStmt::Return(None)),
                    1 | 2 => stmts.push(IrStmt::Branch {
                        cond: None,
                        target: target(&mut random),
                    }),
                    3..=6 => {
                        for part in 0..=random(4) / 3 {
                            stmts.push(IrStmt::Branch {
                                cond: Some(IrExpr::Binary(
                                    BinaryOp::Eq,
                                    Box::new(IrExpr::Const(i as u64)),
                                    Box::new(IrExpr::Const(100 + part as u64)),
                                    IrType::Int64,
                                )),
                                target: target(&mut random),
                            });
                        }
                        if random(4) == 0 {
                            stmts.push(IrStmt::Branch {
                                cond: None,
                                target: target(&mut random),
                            });
                        }
                    }
                    _ => {}
                }
                IrBlock {
                    id: i,
                    start_address: address,
                    end_address: address + 16,
                    stmts,
                }
            })
            .collect();
        CfGraph::from_blocks(blocks)
    }

    #[test]
    fn placed_code_does_what_the_graph_does() {
        let mut seed = 0x9E37_79B9_7F4A_7C15;
        let mut placed = 0;
        for round in 0..20_000 {
            let whole = random_graph(&mut seed, 2 + round % 14);
            let graph = CfGraph::from_blocks(split(whole.blocks.clone(), &mut HashMap::new()));
            // Irreducible graphs never get here in the engine, but are placed
            // correctly too.
            let loops = detect_loops(&graph);
            placed += usize::from(loops.is_reducible);
            let nodes = place(&graph, &loops, &HashMap::new());
            equivalence(&whole, &HashMap::new(), &nodes);
        }
        assert!(placed > 5_000, "{placed}");
    }

    #[test]
    fn deep_nesting_is_cut_without_losing_a_block() {
        // Each block may skip to the end, so each `if` nests in the last one.
        let size = 1_000u64;
        let blocks = (0..size)
            .map(|i| IrBlock {
                id: i as usize,
                start_address: i,
                end_address: i + 1,
                stmts: vec![
                    IrStmt::Comment(i.to_string()),
                    IrStmt::Branch {
                        cond: Some(IrExpr::Const(i)),
                        target: 2 * size - i,
                    },
                ],
            })
            .chain((size..=2 * size).map(|i| IrBlock {
                id: i as usize,
                start_address: i,
                end_address: i + 1,
                stmts: vec![IrStmt::Comment(i.to_string())],
            }))
            .collect();
        let graph = CfGraph::from_blocks(blocks);
        let nodes = place(&graph, &detect_loops(&graph), &HashMap::new());
        equivalence(&graph, &HashMap::new(), &nodes);
    }

    #[test]
    fn the_functions_of_the_fixtures_keep_their_meaning() {
        use crate::decompiler::{
            analysis::DecompilerPipeline, arch::ArchKind, find_function_range,
        };
        let mut names: Vec<String> = vec![
            "structuring_aarch64".into(),
            "onload_aarch64".into(),
            "deep_nesting".into(),
            "jni_sample".into(),
        ];
        for arch in ["aarch64", "armv7a", "x86_64", "i686"] {
            for level in ["O0", "O2"] {
                names.push(format!("accuracy_{arch}_{level}"));
            }
        }
        for arch in ["aarch64", "arm", "thumb", "x86_64", "i686"] {
            for level in ["O0", "O2"] {
                names.push(format!("switches_{arch}_{level}"));
            }
        }
        let mut checked = 0;
        for name in names {
            let path = format!("{}/tests/fixtures/{name}.so", env!("CARGO_MANIFEST_DIR"));
            let ctx = crate::elf_parser::ElfContext::open(&path).unwrap();
            let info = ctx.get_info().unwrap();
            let pipeline = DecompilerPipeline::new(ArchKind::from_e_machine(info.e_machine));
            for symbol in info.syms.iter().filter(|s| s.size > 0) {
                let range = find_function_range(&ctx, symbol.value);
                let Ok(func) = pipeline.analyze_function(
                    &ctx,
                    range.name.clone(),
                    range.start,
                    range.size,
                    range.thumb,
                ) else {
                    continue;
                };
                let mut tables = func.jump_tables.clone();
                let mut graph = CfGraph::from_blocks(split(func.blocks.clone(), &mut tables));
                for (address, table) in &tables {
                    graph.connect_indirect_targets(*address, &table.targets());
                }
                let nodes = place(&graph, &detect_loops(&graph), &tables);
                equivalence(&graph, &tables, &nodes);
                checked += 1;
            }
        }
        assert!(checked > 100, "{checked}");
    }
}
