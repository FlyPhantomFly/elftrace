//! Natural loop detection and reducibility verification.

use super::cfgraph::CfGraph;
use super::dominators::dominators;
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct NaturalLoop {
    pub header: usize,
    pub nodes: HashSet<usize>,
    pub back_edges: Vec<(usize, usize)>,
    pub exit_blocks: Vec<usize>,
}

#[derive(Debug, Clone)]
pub struct LoopInfo {
    pub loops: Vec<NaturalLoop>,
    pub is_reducible: bool,
}

pub fn detect_loops(g: &CfGraph) -> LoopInfo {
    let n = g.blocks.len();
    if n == 0 {
        return LoopInfo {
            loops: Vec::new(),
            is_reducible: true,
        };
    }

    // NOTE: indirect branches do NOT automatically make the graph irreducible.
    // Previously we hard-bailed here (`has_indirect_branch => is_reducible:false`),
    // which forced EVERY function containing a `br xN` (jump table, computed
    // goto, or even a tail-call thunk) into the goto fallback — even when the
    // structurer had recovered all the tables and the visible CFG was perfectly
    // reducible. An indirect-branch block simply has no statically-known succ
    // edges (see CfGraph::from_blocks), so it behaves like a terminator here and
    // contributes no spurious back-edges. The single authority for "did we lose
    // control-flow edges" is now structure_with_tables' all_indirect_resolved gate.
    let dom = dominators(g);
    let mut back_edges = Vec::new();

    for u in 0..n {
        for &v in &g.succ[u] {
            if v < n && dom.dominates(v, u) {
                // v dominates u, so u -> v is a back edge and v is the header
                back_edges.push((u, v));
            }
        }
    }

    let all_back_edges = back_edges.clone();

    // Group back-edges by header
    let mut header_to_backedges: std::collections::BTreeMap<usize, Vec<usize>> =
        std::collections::BTreeMap::new();
    for (from, to) in back_edges {
        header_to_backedges.entry(to).or_default().push(from);
    }

    let mut loops = Vec::new();
    let mut is_reducible = true;

    for (&header, from_nodes) in &header_to_backedges {
        if crate::request::stopped() {
            break;
        }
        // Dead code that jumps into a live loop is not a second entry.
        let counts = |from: usize| dom.reached(from) || !dom.reached(header);
        let mut loop_nodes = HashSet::new();
        loop_nodes.insert(header);

        let mut worklist = Vec::new();
        for &from in from_nodes {
            if from != header {
                loop_nodes.insert(from);
                worklist.push(from);
            }
        }

        while let Some(curr) = worklist.pop() {
            for &p in &g.pred[curr] {
                if counts(p) && !loop_nodes.contains(&p) {
                    loop_nodes.insert(p);
                    worklist.push(p);
                }
            }
        }

        // Verify single entry: no edge from outside loop into a body node other than header
        for &node in &loop_nodes {
            if node != header {
                for &p in &g.pred[node] {
                    if counts(p) && !loop_nodes.contains(&p) {
                        // Edge enters loop at a node other than the header -> IRREDUCIBLE!
                        is_reducible = false;
                    }
                }
            }
        }

        // Collect exit blocks
        let mut exit_blocks = Vec::new();
        for &node in &loop_nodes {
            for &s in &g.succ[node] {
                if !loop_nodes.contains(&s) && !exit_blocks.contains(&node) {
                    exit_blocks.push(node);
                }
            }
        }

        let back_edge_pairs: Vec<(usize, usize)> =
            from_nodes.iter().map(|&from| (from, header)).collect();

        loops.push(NaturalLoop {
            header,
            nodes: loop_nodes,
            back_edges: back_edge_pairs,
            exit_blocks,
        });
    }

    // Check if forward graph (CFG with back-edges removed) contains any cycles.
    // If a cycle exists without a back-edge to a dominating header, the graph is IRREDUCIBLE!
    if is_reducible {
        let mut forward_succ = g.succ.clone();
        for (from, to) in all_back_edges {
            if from < forward_succ.len() {
                forward_succ[from].retain(|&v| v != to);
            }
        }
        if has_cycle(&forward_succ, n) {
            is_reducible = false;
        }
    }

    // Sort loops innermost first: smaller node count first
    loops.sort_by_key(|l| l.nodes.len());

    LoopInfo {
        loops,
        is_reducible,
    }
}

/// Depth-first search with its own stack: a long function is a long chain of
/// blocks, and the call stack of an Android thread is short.
fn has_cycle(succ: &[Vec<usize>], n: usize) -> bool {
    const OPEN: u8 = 1;
    const DONE: u8 = 2;
    let mut state = vec![0u8; n];
    for start in 0..n {
        if state[start] != 0 {
            continue;
        }
        state[start] = OPEN;
        let mut stack = vec![(start, 0)];
        while let Some((node, next)) = stack.last_mut() {
            let Some(&to) = succ[*node].get(*next) else {
                state[*node] = DONE;
                stack.pop();
                continue;
            };
            *next += 1;
            match state.get(to) {
                Some(&OPEN) => return true,
                Some(0) => {
                    state[to] = OPEN;
                    stack.push((to, 0));
                }
                _ => {}
            }
        }
    }
    false
}
