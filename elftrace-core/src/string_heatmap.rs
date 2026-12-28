//! String-to-function heatmap: which function's code addresses which strings,
//! so a cluster of related strings points at the code that owns them.

use crate::elf_parser::ElfContext;
use crate::model::{StringHeat, StringHeatRow};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Functions listed at most, those with the most strings first.
const MAX_ROWS: usize = 200;
/// Strings quoted per function.
const SAMPLE: usize = 5;

/// For every function, the strings its code loads the address of. A string
/// loaded by several functions counts for each of them.
pub fn build(ctx: &ElfContext) -> Result<StringHeat, String> {
    let strings = ctx.extract_strings()?;
    let by_address: HashMap<u64, &str> = strings
        .data
        .iter()
        .filter(|item| item.vaddr != 0)
        .map(|item| (item.vaddr, item.string.as_str()))
        .collect();
    crate::request::check()?;
    let refs = crate::xref::data_refs_in_code(ctx, &|address| by_address.contains_key(&address))?;

    let starts = ctx.code_functions();
    let mut per_function: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for (site, string_address) in refs {
        if let Some(&function) = starts.range(..=site).next_back() {
            per_function
                .entry(function)
                .or_default()
                .insert(string_address);
        }
    }

    let cells = per_function.values().map(BTreeSet::len).sum();
    let truncated = per_function.len() > MAX_ROWS;
    let mut ranked: Vec<(u64, BTreeSet<u64>)> = per_function.into_iter().collect();
    ranked.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
    ranked.truncate(MAX_ROWS);
    let stubs: HashMap<u64, &str> = ctx.plt_stubs().collect();
    Ok(StringHeat {
        rows: ranked
            .into_iter()
            .map(|(function, addresses)| StringHeatRow {
                function,
                function_name: ctx
                    .code_name(&stubs, function)
                    .unwrap_or_else(|| format!("sub_{function:08X}")),
                strings: addresses.len(),
                sample: addresses
                    .iter()
                    .take(SAMPLE)
                    .filter_map(|address| by_address.get(address))
                    .map(|text| text.to_string())
                    .collect(),
            })
            .collect(),
        cells,
        truncated,
    })
}
