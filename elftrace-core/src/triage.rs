//! Constant-return triage.
//!
//! A license check, an integrity gate or a stubbed-out feature usually looks
//! the same in the decompiler: a short function whose tail is `mov w0, #1`.
//! Reading it by hand is fine once, useless across a thousand functions.
//!
//! This module runs a function several times with different arguments and
//! reports when nothing depends on them: same return value, same writes, same
//! strings. That is a cheap way to surface the gates worth looking at.

use crate::emulator::{self, Emulation, EmulationOptions};

#[derive(Debug, Clone, Default)]
pub struct Triage {
    /// Argument sets that actually ran to `ret`; fewer than two means the
    /// function faulted or looped and nothing can be concluded.
    pub returned: usize,
    pub attempted: usize,
    /// The return value every completed run produced.
    pub return_value: Option<u64>,
    /// True when every completed run returned the same value.
    pub constant_return: bool,
    /// True when every completed run wrote the same addresses.
    pub same_writes: bool,
    /// True when every completed run produced the same strings.
    pub same_strings: bool,
    pub notes: Vec<String>,
}

impl Triage {
    /// The interesting verdict: the function ignored its arguments entirely.
    pub fn is_constant(&self) -> bool {
        self.returned >= 2 && self.constant_return && self.same_writes && self.same_strings
    }
}

/// Argument values a gate is most likely to distinguish between: zero, one,
/// a small pointer-looking value and two large ones.
fn probe_arguments() -> Vec<Vec<u64>> {
    vec![
        vec![0],
        vec![1],
        vec![2],
        vec![0x1000],
        vec![0xdead_beef],
        vec![0x7fff_0000],
    ]
}

/// Run `address` once per probe argument set and summarise what changed.
pub fn probe(
    raw: &[u8],
    address: u64,
    samples: usize,
    base: &EmulationOptions,
) -> Result<Triage, String> {
    let sets = probe_arguments();
    let samples = samples.clamp(2, sets.len());
    let mut triage = Triage {
        attempted: samples,
        ..Default::default()
    };
    let mut first: Option<Emulation> = None;
    let mut constant = true;
    let mut same_writes = true;
    let mut same_strings = true;
    for args in sets.into_iter().take(samples) {
        crate::request::check()?;
        let options = EmulationOptions {
            args,
            ..base.clone()
        };
        let Ok(run) = emulator::emulate_function(raw, address, &options) else {
            continue;
        };
        if !run.returned {
            triage.notes.push(format!(
                "one run stopped at '{}' instead of returning; the verdict only covers the runs that completed",
                run.stop_reason
            ));
            continue;
        }
        triage.returned += 1;
        match &first {
            None => first = Some(run),
            Some(reference) => {
                if run.return_value != reference.return_value {
                    constant = false;
                }
                let addresses =
                    |e: &Emulation| e.writes.iter().map(|(a, _)| *a).collect::<Vec<_>>();
                if addresses(&run) != addresses(reference) {
                    same_writes = false;
                }
                if run.strings != reference.strings {
                    same_strings = false;
                }
            }
        }
    }
    triage.constant_return = constant && triage.returned >= 2;
    triage.same_writes = same_writes && triage.returned >= 2;
    triage.same_strings = same_strings && triage.returned >= 2;
    if let Some(run) = first {
        triage.return_value = Some(run.return_value);
    }
    Ok(triage)
}
