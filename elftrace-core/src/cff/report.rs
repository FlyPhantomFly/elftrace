//! The replies of the flattening tools, one shape for AI clients and the app.

use super::code::Arch;
use super::opaque;
use super::patch::Plan;
use super::recover::{Edge, Node, Target};
use super::{Analysis, Scan};
use serde_json::{json, Value};

fn hex(address: u64) -> String {
    format!("0x{address:x}")
}

fn bytes(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn target(to: Target) -> String {
    match to {
        Target::Case(at) => hex(at),
        Target::Return => "return".to_string(),
        Target::Exit => "exit".to_string(),
    }
}

/// One page of a scan. Without `all`, only the functions that passed.
pub fn scan(found: &Scan, all: bool, offset: usize, limit: usize) -> Value {
    let flattened = found.hits.iter().filter(|h| h.flattened).count();
    let listed: Vec<Value> = found
        .hits
        .iter()
        .filter(|h| all || h.flattened)
        .skip(offset)
        .take(limit)
        .map(|h| {
            json!({
                "name": h.name,
                "address": hex(h.address),
                "size": h.size,
                "score": rounded(h.score),
                "cases": h.cases,
                "dispatcher": hex(h.dispatcher),
                "state": h.state,
                "flattened": h.flattened,
            })
        })
        .collect();
    json!({
        "scanned": found.scanned,
        "not_scanned": found.left,
        "not_confirmed": found.unconfirmed,
        "flattened_count": flattened,
        "candidates": found.hits.len(),
        "offset": offset,
        "returned": listed.len(),
        "functions": listed,
    })
}

fn rounded(score: f64) -> f64 {
    (score * 100.0).round() / 100.0
}

fn node(arch: Arch, node: &Node) -> Value {
    let next: Vec<String> = node.edge.targets().into_iter().map(target).collect();
    let mut row = json!({"address": hex(node.address), "next": next});
    match &node.edge {
        Edge::One(_) => row["kind"] = json!("one"),
        Edge::Two { at, cond, .. } => {
            // `next` is where it goes when the condition holds, then when not.
            row["kind"] = json!("two");
            row["at"] = json!(hex(*at));
            if let Some(cond) = cond {
                row["condition"] = json!(cond.name(arch));
            }
        }
        Edge::Several(_) => row["kind"] = json!("several"),
        Edge::Unresolved(why) => {
            row["kind"] = json!("unresolved");
            row["why"] = json!(why);
        }
    }
    row
}

/// The functions with branches to fold.
pub fn folding_scan(found: &opaque::Listing, offset: usize, limit: usize) -> Value {
    let listed: Vec<Value> = found
        .hits
        .iter()
        .skip(offset)
        .take(limit)
        .map(|h| {
            json!({
                "name": h.name,
                "address": hex(h.address),
                "size": h.size,
                "branches": h.branches,
            })
        })
        .collect();
    json!({
        "scanned": found.scanned,
        "not_scanned": found.left,
        "foldable_count": found.hits.len(),
        "offset": offset,
        "returned": listed.len(),
        "functions": listed,
    })
}

/// The branches of one function that go one way, and the ones left alone.
pub fn folding(found: &opaque::Folding, applied: bool) -> Value {
    let branches: Vec<Value> = found
        .branches
        .iter()
        .map(|b| {
            let reads: Vec<Value> = b
                .reads
                .iter()
                .map(|g| {
                    json!({
                        "address": hex(g.address),
                        "name": g.name,
                        "value": hex(g.value),
                    })
                })
                .collect();
            json!({
                "address": hex(b.address),
                "instruction": b.instruction,
                "taken": b.taken,
                "target": hex(b.target),
                "original": bytes(&b.original),
                "patched": bytes(&b.patched),
                "reads": reads,
            })
        })
        .collect();
    let left: Vec<Value> = found
        .left
        .iter()
        .map(|l| {
            json!({
                "address": hex(l.address),
                "instruction": l.instruction,
                "why": l.why,
            })
        })
        .collect();
    json!({
        "function": found.name,
        "address": hex(found.start),
        "applied": applied,
        "branches": branches,
        "left": left,
        "runs_compared": found.runs_compared,
    })
}

/// The graph emulation recovered for one function.
pub fn recovery(analysis: &Analysis) -> Value {
    let Analysis {
        loaded,
        shape,
        recovery,
    } = analysis;
    let arch = loaded.function.arch;
    json!({
        "function": loaded.name,
        "address": hex(loaded.start),
        "size": loaded.size,
        "score": rounded(shape.score),
        "dispatcher": hex(shape.dispatcher),
        "predispatcher": hex(shape.predispatcher),
        "state": shape.state,
        "patchable": shape.is_flattened() && recovery.confident(),
        "doubts": recovery.doubts,
        "entry": node(arch, &recovery.entry),
        "cases": recovery.cases.iter().map(|n| node(arch, n)).collect::<Vec<_>>(),
        "unreached": recovery.unreached.iter().map(|&a| hex(a)).collect::<Vec<_>>(),
    })
}

/// The patches that passed the comparison, and the ways out left alone.
pub fn plan(plan: &Plan, applied: bool) -> Value {
    let patches: Vec<Value> = plan
        .patches
        .iter()
        .map(|p| {
            json!({
                "address": hex(p.address),
                "case": hex(p.case),
                "targets": p.targets.iter().map(|&a| hex(a)).collect::<Vec<_>>(),
                "original": bytes(&p.original),
                "patched": bytes(&p.patched),
                "before": p.before,
                "after": p.after,
            })
        })
        .collect();
    let left: Vec<Value> = plan
        .left
        .iter()
        .map(|l| {
            json!({
                "case": hex(l.case),
                "at": l.at.map(hex),
                "why": l.why,
            })
        })
        .collect();
    json!({
        "function": plan.analysis.loaded.name,
        "address": hex(plan.analysis.loaded.start),
        "applied": applied,
        "patches": patches,
        "left": left,
        "paths_compared": plan.paths_compared,
        "runs_compared": plan.runs_compared,
    })
}
