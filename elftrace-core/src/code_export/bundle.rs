//! The export of a Hermes bundle: JavaScript instead of C, function ids instead
//! of addresses, and on request a source map.
//!
//! A release build has no debug info, so its stack traces read `address at
//! index.android.bundle:1:48213`. The number is the place in all bodies laid end
//! to end ([`HermesBundle::virtual_offsets`]). The map has one entry per function
//! for it, so the tools that read traces (`metro-symbolicate`) lead to the
//! function in the exported file.

use super::*;
use crate::hermes::HermesBundle;

/// Bytes of a function that is still decompiled. Generated tables above this
/// (a million bytes in one bundle) take hermes-decomp many minutes, and one of
/// them would use up the time of all others.
const MAX_DECOMPILED: u32 = 512 * 1024;

/// The function ids `options` selects, before `offset` and `limit`.
pub fn targets(bundle: &HermesBundle, options: &Options) -> Result<Vec<u32>, String> {
    let count = bundle.summary().function_count;
    if options.scope != Scope::Callees {
        let needle = options.filter.trim().to_lowercase();
        return Ok((0..count)
            .filter(|id| needle.is_empty() || bundle.name_of(*id).to_lowercase().contains(&needle))
            .collect());
    }
    let start = u32::try_from(options.address)
        .ok()
        .filter(|id| *id < count)
        .ok_or_else(|| format!("no function {} in this bundle", options.address))?;
    let mut seen = BTreeSet::from([start]);
    let mut queue = VecDeque::from([(start, 0usize)]);
    let mut out = Vec::new();
    while let Some((id, depth)) = queue.pop_front() {
        crate::request::check()?;
        out.push(id);
        if depth < options.depth.min(MAX_DEPTH) {
            for closure in bundle.function_calls(id)?.closures {
                if seen.insert(closure.function_id) {
                    queue.push_back((closure.function_id, depth + 1));
                }
            }
        }
    }
    Ok(out)
}

/// Decompile the selected functions into `out`, a file called `source`, and make
/// the source map when asked for. A function hermes-decomp fails on is written as HASM.
pub fn write(
    bundle: &HermesBundle,
    options: &Options,
    source: &str,
    out: &mut dyn Write,
) -> Result<(Summary, Option<String>), String> {
    let targets = targets(bundle, options)?;
    let selected = page(&targets, options)?;
    let mut summary = Summary {
        total: targets.len(),
        ..Summary::default()
    };
    let mut out = Counted { out, bytes: 0 };
    let info = bundle.summary();
    let title = match options.title.trim() {
        "" => info.file.as_str(),
        title => title,
    };
    let starts = bundle.virtual_offsets();
    let mut map = SourceMap::default();
    let mut line = 0u32;
    let head = match options.format {
        Format::C => format!(
            "// {} (Hermes v{}), {} of {} functions, decompiled by ELFTrace {}\n",
            title.replace(['\n', '\r'], " "),
            info.version,
            selected.len(),
            targets.len(),
            env!("CARGO_PKG_VERSION")
        ),
        Format::Json => format!(
            "{{\"format\":\"elftrace-code\",\"version\":1,\"bundle\":{},\"functions\":[",
            json!({"name": title, "bytecode_version": info.version,
                "elftrace": env!("CARGO_PKG_VERSION")})
        ),
    };
    line += head.matches('\n').count() as u32;
    out.put(&head)?;
    let mut written = 0usize;
    for &id in selected {
        let name = bundle.name_of(id);
        crate::request::progress(written as u64, selected.len() as u64, &name);
        let header = &bundle.file().function_headers[id as usize];
        let (start, size) = (starts[id as usize], header.bytecode_size_in_bytes());
        let code = if size > MAX_DECOMPILED {
            bundle.disasm_instead(id, &format!("{size} bytes are too many to decompile here"))
        } else {
            bundle.decompile_or_disasm(id)
        };
        if crate::request::timed_out() && !crate::request::cancelled() {
            summary.stopped = Some("timeout");
            break;
        }
        crate::request::check()?;
        let (code, error) = match code {
            Ok(done) => (Some(done.code), done.note),
            Err(error) => (None, Some(error)),
        };
        let row = match options.format {
            Format::C => {
                let head = format!(
                    "\n// #{id} {}  1:{start} ({size} bytes)\n",
                    name.replace(['\n', '\r'], " ")
                );
                map.function(start, size, line + 2, &name);
                let missing = || {
                    let error = error.as_deref().unwrap_or_default();
                    format!("// not decompiled: {}", error.replace('\n', " "))
                };
                let body = code
                    .as_deref()
                    .map_or_else(missing, |c| c.trim_end().to_string());
                format!("{head}{body}\n")
            }
            Format::Json => {
                let closures = bundle.function_calls(id)?.closures;
                let row = json!({
                    "id": id,
                    "name": name,
                    "virtual_offset": start,
                    "offset": header.offset(),
                    "size": size,
                    "closures": closures
                        .iter()
                        .map(|c| json!({"id": c.function_id, "name": c.name}))
                        .collect::<Vec<Value>>(),
                    "code": code,
                    "error": error,
                });
                format!("{}\n{row}", if written == 0 { "" } else { "," })
            }
        };
        if out.bytes + row.len() as u64 > MAX_BYTES {
            summary.stopped = Some("size");
            break;
        }
        line += row.matches('\n').count() as u32;
        out.put(&row)?;
        written += 1;
        match error {
            None => summary.decompiled += 1,
            Some(error) => {
                summary.failed += 1;
                if summary.errors.len() < MAX_ERRORS {
                    summary.errors.push(json!({
                        "name": name,
                        "address": format!("#{id}"),
                        "error": error,
                    }));
                }
            }
        }
    }
    let next = options.offset + written;
    summary.next_offset = (next < targets.len()).then_some(next);
    match (options.format, summary.stopped) {
        (Format::Json, stopped) => out.put(&format!(
            "\n],\"total\":{},\"stopped\":{}}}\n",
            targets.len(),
            json!(stopped)
        ))?,
        (Format::C, Some(reason)) => out.put(&format!(
            "\n// stopped early ({reason}): {} functions are missing\n",
            selected.len() - written
        ))?,
        (Format::C, None) => {}
    }
    summary.bytes = out.bytes;
    let map =
        (options.source_map && options.format == Format::C).then(|| map.into_json(title, source));
    Ok((summary, map))
}

#[derive(Default)]
struct SourceMap {
    /// Start, end, line in the export (from 0) and name of each function.
    functions: Vec<(u32, u32, u32, String)>,
}

impl SourceMap {
    fn function(&mut self, start: u32, size: u32, line: u32, name: &str) {
        let end = start.saturating_add(size);
        self.functions.push((start, end, line, name.to_string()));
    }

    fn into_json(mut self, file: &str, source: &str) -> String {
        self.functions.sort_by_key(|function| function.0);
        let mut mappings = String::new();
        let mut names: Vec<&str> = Vec::new();
        let (mut column, mut line) = (0i64, 0i64);
        let mut covered = 0u32;
        let mut put = |fields: &[i64]| {
            if !mappings.is_empty() {
                mappings.push(',');
            }
            fields.iter().for_each(|field| vlq(*field, &mut mappings));
        };
        for (start, end, at, name) in &self.functions {
            if start == end {
                continue;
            }
            // Nothing is known of what lies between two exported functions.
            if *start > covered {
                put(&[i64::from(covered) - column]);
                column = i64::from(covered);
            }
            let step = i64::from(!names.is_empty());
            names.push(name);
            put(&[
                i64::from(*start) - column,
                0,
                i64::from(*at) - line,
                0,
                step,
            ]);
            (column, line) = (i64::from(*start), i64::from(*at));
            covered = *end;
        }
        put(&[i64::from(covered) - column]);
        json!({
            "version": 3,
            "file": file,
            "sources": [source],
            "names": names,
            "mappings": mappings,
        })
        .to_string()
    }
}

/// One number of a source map segment.
fn vlq(value: i64, out: &mut String) {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut rest = value.unsigned_abs() << 1 | u64::from(value < 0);
    loop {
        let digit = (rest & 31) as usize;
        rest >>= 5;
        out.push(char::from(DIGITS[digit | if rest > 0 { 32 } else { 0 }]));
        if rest == 0 {
            return;
        }
    }
}
