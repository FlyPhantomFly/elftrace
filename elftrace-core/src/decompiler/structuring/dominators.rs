//! Dominator and post-dominator trees (Cooper, Harvey and Kennedy).

use super::cfgraph::CfGraph;

/// Which block every path to a block has to pass.
pub struct DomTree {
    parent: Vec<Option<usize>>,
    /// Position of a block among its ancestors: 0 for a root.
    depth: Vec<usize>,
    /// A root leads here.
    reached: Vec<bool>,
}

impl DomTree {
    /// The closest strict dominator; `None` for a root.
    pub fn parent(&self, node: usize) -> Option<usize> {
        self.parent.get(node).copied().flatten()
    }

    /// False for code nothing leads to.
    pub fn reached(&self, node: usize) -> bool {
        self.reached.get(node).copied().unwrap_or(false)
    }

    /// True when every path to `node` passes `by`. A block dominates itself.
    pub fn dominates(&self, by: usize, node: usize) -> bool {
        if by >= self.depth.len() || node >= self.depth.len() {
            return false;
        }
        let mut at = node;
        while self.depth[at] > self.depth[by] {
            match self.parent[at] {
                Some(parent) => at = parent,
                None => return false,
            }
        }
        at == by
    }
}

/// The dominator tree of a graph given by its edges in both directions. The
/// `roots` hang off one virtual node. Parts of the graph no root leads to have
/// no parent, or with `cover` a root of their own; edges from them into the
/// rest never happen, so they do not count there.
fn tree(succ: &[Vec<usize>], pred: &[Vec<usize>], roots: &[usize], cover: bool) -> DomTree {
    let n = succ.len();
    let top = n;
    // Blocks in post-order, by a depth-first walk with its own stack.
    let mut order: Vec<usize> = Vec::with_capacity(n + 1);
    let mut number = vec![usize::MAX; n + 1];
    let mut seen = vec![false; n];
    // 0 for what the roots lead to, then one number for each other part.
    let mut part = vec![0usize; n];
    let mut is_root = vec![false; n];
    let all = || if cover { 0..n } else { 0..0 };
    let rest = all()
        .filter(|&node| pred[node].is_empty())
        .chain(all())
        .map(|node| (node, node + 1));
    for (root, number_of_part) in roots.iter().map(|&root| (root, 0)).chain(rest) {
        if root >= n || std::mem::replace(&mut seen[root], true) {
            continue;
        }
        is_root[root] = true;
        let mut stack = vec![(root, 0)];
        while let Some((node, next)) = stack.last_mut() {
            match succ[*node].get(*next) {
                Some(&to) => {
                    *next += 1;
                    if to < n && !std::mem::replace(&mut seen[to], true) {
                        stack.push((to, 0));
                    }
                }
                None => {
                    part[*node] = number_of_part;
                    number[*node] = order.len();
                    order.push(*node);
                    stack.pop();
                }
            }
        }
    }
    // A root an earlier one also leads to is still a root.
    for &root in roots.iter().filter(|root| **root < n) {
        is_root[root] = true;
    }
    number[top] = order.len();

    let mut idom = vec![usize::MAX; n + 1];
    idom[top] = top;
    let mut changed = true;
    while changed && !crate::request::stopped() {
        changed = false;
        for &node in order.iter().rev() {
            let mut best = if is_root[node] { top } else { usize::MAX };
            for &from in &pred[node] {
                if from >= n || idom[from] == usize::MAX || part[from] != part[node] {
                    continue;
                }
                if best == usize::MAX {
                    best = from;
                    continue;
                }
                let mut other = from;
                while best != other {
                    while number[best] < number[other] {
                        best = idom[best];
                    }
                    while number[other] < number[best] {
                        other = idom[other];
                    }
                }
            }
            if best != idom[node] {
                idom[node] = best;
                changed = true;
            }
        }
    }

    let mut depth = vec![0; n];
    let mut parent = vec![None; n];
    // A parent comes before its children in reverse post-order.
    for &node in order.iter().rev() {
        if idom[node] < n {
            parent[node] = Some(idom[node]);
            depth[node] = depth[idom[node]] + 1;
        }
    }
    let reached = (0..n).map(|node| seen[node] && part[node] == 0).collect();
    DomTree {
        parent,
        depth,
        reached,
    }
}

/// Dominators of a plain graph given by its edges in both directions.
pub(crate) fn of_edges(succ: &[Vec<usize>], pred: &[Vec<usize>], entry: usize) -> DomTree {
    tree(succ, pred, &[entry], true)
}

/// Dominators from the entry. Unreachable code has roots of its own, so a loop
/// in it is still seen as one.
pub fn dominators(g: &CfGraph) -> DomTree {
    tree(&g.succ, &g.pred, &[g.entry], true)
}

/// The closest dominator of each block.
pub fn idom(g: &CfGraph) -> Vec<Option<usize>> {
    dominators(g).parent
}

/// The closest block every path from a block to an exit passes. `None` when the
/// paths share only the exit itself, or never reach one.
pub fn ipost_dom(g: &CfGraph) -> Vec<Option<usize>> {
    let exits: Vec<usize> = (0..g.blocks.len())
        .filter(|&i| g.succ[i].is_empty())
        .collect();
    tree(&g.pred, &g.succ, &exits, false).parent
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// The definition: the largest sets with `dom(i) = {i} + the intersection
    /// of dom(p) over the predecessors p`, and `{i}` for a root.
    fn sets(pred: &[Vec<usize>], roots: &[usize]) -> Vec<HashSet<usize>> {
        let n = pred.len();
        let mut dom: Vec<HashSet<usize>> = vec![(0..n).collect(); n];
        let mut changed = true;
        while changed {
            changed = false;
            for i in 0..n {
                let mut new: HashSet<usize> = if roots.contains(&i) {
                    HashSet::new()
                } else {
                    let all: HashSet<usize> = (0..n).collect();
                    pred[i]
                        .iter()
                        .fold(all, |set, &p| set.intersection(&dom[p]).copied().collect())
                };
                new.insert(i);
                if new != dom[i] {
                    dom[i] = new;
                    changed = true;
                }
            }
        }
        dom
    }

    #[test]
    fn the_trees_match_the_definition_on_random_graphs() {
        let mut state = 7u32;
        let mut random = |below: usize| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) as usize % below
        };
        for round in 0..600 {
            let n = 2 + round % 12;
            let mut succ = vec![Vec::new(); n];
            let mut pred = vec![Vec::new(); n];
            for (from, out) in succ.iter_mut().enumerate() {
                for _ in 0..random(3) {
                    let to = random(n);
                    if !out.contains(&to) {
                        out.push(to);
                        pred[to].push(from);
                    }
                }
            }
            let mut roots = vec![0];
            roots.extend((1..n).filter(|&i| pred[i].is_empty()));
            let expected = sets(&pred, &roots);
            for cover in [false, true] {
                let found = tree(&succ, &pred, &roots, cover);
                for (node, expected) in expected.iter().enumerate() {
                    // Everything "dominates" what no root leads to.
                    let unreachable = expected.len() == n && {
                        let mut reach = roots.clone();
                        let mut at = 0;
                        while at < reach.len() {
                            for &to in &succ[reach[at]] {
                                if !reach.contains(&to) {
                                    reach.push(to);
                                }
                            }
                            at += 1;
                        }
                        !reach.contains(&node)
                    };
                    if unreachable {
                        assert!(cover || found.parent(node).is_none());
                        continue;
                    }
                    for by in 0..n {
                        assert_eq!(
                            found.dominates(by, node),
                            expected.contains(&by),
                            "{by} over {node} from {roots:?} in {succ:?}"
                        );
                    }
                }
            }
        }
    }
}
