//! String-to-function heatmap: which function loads which strings, so a
//! cluster of related strings points at the code that owns them.

use crate::elf_parser::ElfContext;
use crate::model::{StringHeat, StringHeatCell, StringHeatRow};
use std::collections::HashMap;

/// Rows returned at most; the report says how many were cut.
const MAX_ROWS: usize = 20_000;

fn function_of(ctx: &ElfContext, address: u64) -> Option<(u64, String)> {
    let info = ctx.get_info().ok()?;
    let mut best: Option<&crate::model::SymsDTO> = None;
    for sym in &info.syms {
        if sym.value == 0 || sym.value > address {
            continue;
        }
        let end = sym.value + sym.size.max(1);
        if address < end && best.map(|b| sym.value > b.value).unwrap_or(true) {
            best = Some(sym);
        }
    }
    best.map(|b| (b.value, b.sym.clone()))
}

/// For every string the image references, the function that references it.
/// A string can be loaded by several functions: each pair is one cell.
pub fn build(ctx: &ElfContext) -> StringHeat {
    let mut cells: Vec<StringHeatCell> = Vec::new();
    let mut per_function: HashMap<(u64, String), Vec<String>> = HashMap::new();

    if let Ok(strings) = ctx.extract_strings() {
        for item in strings.data {
            let Some((function, name)) = function_of(ctx, item.vaddr) else {
                continue;
            };
            if cells.len() >= MAX_ROWS {
                break;
            }
            cells.push(StringHeatCell {
                function,
                function_name: name.clone(),
                string: item.string.clone(),
                string_address: item.vaddr,
            });
            per_function.entry((function, name)).or_default().push(item.string);
        }
    }

    let mut rows: Vec<StringHeatRow> = per_function
        .into_iter()
        .map(|((function, function_name), strings)| StringHeatRow {
            function,
            function_name,
            strings: strings.len(),
            sample: strings.into_iter().take(5).collect(),
        })
        .collect();
    rows.sort_by(|a, b| b.strings.cmp(&a.strings).then(a.function.cmp(&b.function)));
    let truncated = rows.len() > 200;
    rows.truncate(200);
    StringHeat {
        rows,
        cells: cells.len(),
        truncated,
    }
}

/// The heatmap as JSON, for the JNI bridge.
pub fn build_json(ctx: &ElfContext) -> String {
    serde_json::to_string(&build(ctx)).unwrap_or_else(|_| "{}".to_string())
}
