//! The `dex_*` MCP tools: questions about the bytecode of a whole package.
//!
//! [`crate::dex`] reads one image; this joins the images of an APK, a split
//! bundle or a bare `.dex`, and pages the answers.

use crate::dex::{descriptor, Dex, Target};
use crate::elf_parser::RawImage;
use serde_json::{json, Value};

/// Characters of one string constant shown; some hold whole files.
const MAX_STRING: usize = 4000;

/// A window over a result list.
#[derive(Debug, Clone, Copy)]
pub struct Page {
    pub offset: usize,
    pub limit: usize,
}

impl Page {
    fn holds(&self, index: usize) -> bool {
        index >= self.offset && index - self.offset < self.limit
    }
}

/// The DEX images a path holds, as `(member name, bytes)`.
fn images(path: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let raw = RawImage::open(path).map_err(|e| format!("cannot read '{path}': {e}"))?;
    if raw.starts_with(b"dex\n") {
        let name = path.rsplit('/').next().unwrap_or(path).to_string();
        return Ok(vec![(name, raw.to_vec())]);
    }
    let package = crate::apk::open(path, &raw)
        .map_err(|_| format!("'{path}' is neither a DEX file nor an APK"))?;
    let mut out = Vec::new();
    for entry in package.entries.iter().filter(|entry| entry.kind == "dex") {
        crate::request::check()?;
        out.push((entry.name.clone(), crate::apk::extract(&raw, entry)?));
    }
    if out.is_empty() {
        return Err(format!("'{path}' has no classes*.dex"));
    }
    Ok(out)
}

fn named<T>(name: &str, result: Result<T, String>) -> Result<T, String> {
    result.map_err(|error| format!("{name}: {error}"))
}

/// Classes whose descriptor contains `filter`, or the full outline of `class`.
pub fn classes(
    path: &str,
    filter: Option<&str>,
    class: Option<&str>,
    page: Page,
) -> Result<Value, String> {
    let images = images(path)?;
    if let Some(class) = class {
        let wanted = descriptor(class);
        let (name, dex, index) = find_class(&images, &wanted)?;
        let (fields, methods) = named(name, dex.outline(index))?;
        let mut row = class_row(name, &dex, index)?;
        row["field_list"] = json!(fields);
        row["method_list"] = json!(methods);
        return Ok(json!({
            "path": path,
            "dex_files": images.len(),
            "total": 1,
            "offset": 0,
            "returned": 1,
            "truncated": false,
            "classes": [row],
        }));
    }
    // `com.example` and `com/example` both work as a filter.
    let needle = filter.map(|text| text.to_lowercase().replace('.', "/"));
    let mut total = 0;
    let mut rows = Vec::new();
    for (name, bytes) in &images {
        let dex = named(name, Dex::parse(bytes))?;
        for index in 0..dex.class_count() {
            if index.is_multiple_of(1024) {
                crate::request::check()?;
            }
            // A class whose name cannot be read is still counted, so the
            // total agrees with the header.
            let shown = match (&needle, dex.class_name(index)) {
                (None, _) => true,
                (Some(needle), Ok(class)) => class.to_lowercase().contains(needle.as_str()),
                (Some(_), Err(_)) => false,
            };
            if !shown {
                continue;
            }
            if page.holds(total) {
                rows.push(class_row(name, &dex, index).unwrap_or_else(|error| {
                    json!({
                        "dex": name, "class": format!("<{error}>"), "access": "",
                        "superclass": null, "interfaces": [], "source_file": null,
                        "fields": 0, "methods": 0,
                    })
                }));
            }
            total += 1;
        }
    }
    Ok(json!({
        "path": path,
        "dex_files": images.len(),
        "total": total,
        "offset": page.offset,
        "returned": rows.len(),
        "truncated": page.offset + rows.len() < total,
        "classes": rows,
    }))
}

fn class_row(name: &str, dex: &Dex, index: usize) -> Result<Value, String> {
    let class = named(name, dex.class(index))?;
    let mut row = json!(class);
    row["dex"] = json!(name);
    Ok(row)
}

fn find_class<'a>(
    images: &'a [(String, Vec<u8>)],
    wanted: &str,
) -> Result<(&'a str, Dex<'a>, usize), String> {
    for (name, bytes) in images {
        let dex = named(name, Dex::parse(bytes))?;
        for index in 0..dex.class_count() {
            if dex.class_name(index).is_ok_and(|class| class == wanted) {
                return Ok((name, dex, index));
            }
        }
    }
    Err(format!(
        "no class {wanted} in this package; list names with dex_classes 'filter'"
    ))
}

/// String constants, optionally only those containing `filter`.
pub fn strings(path: &str, filter: Option<&str>, page: Page) -> Result<Value, String> {
    let images = images(path)?;
    let needle = filter.map(str::to_lowercase);
    let mut total = 0;
    let mut rows = Vec::new();
    for (name, bytes) in &images {
        let dex = named(name, Dex::parse(bytes))?;
        for index in 0..dex.string_count() {
            if index.is_multiple_of(4096) {
                crate::request::check()?;
            }
            let Ok(text) = dex.string(index) else {
                continue;
            };
            if needle
                .as_ref()
                .is_some_and(|needle| !text.to_lowercase().contains(needle.as_str()))
            {
                continue;
            }
            if page.holds(total) {
                rows.push(json!({"dex": name, "index": index, "value": shortened(&text)}));
            }
            total += 1;
        }
    }
    Ok(json!({
        "path": path,
        "total": total,
        "offset": page.offset,
        "returned": rows.len(),
        "truncated": page.offset + rows.len() < total,
        "strings": rows,
    }))
}

fn shortened(text: &str) -> String {
    match text.char_indices().nth(MAX_STRING) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text.to_string(),
    }
}

/// The Dalvik bytecode of one method.
pub fn disasm(
    path: &str,
    class: &str,
    method: &str,
    signature: Option<&str>,
    page: Page,
) -> Result<Value, String> {
    let images = images(path)?;
    let wanted = descriptor(class);
    let (name, dex, index) = find_class(&images, &wanted)?;
    let (_, methods) = named(name, dex.outline(index))?;
    let found: Vec<_> = methods
        .iter()
        .filter(|row| row.name == method && signature.is_none_or(|wanted| row.signature == wanted))
        .collect();
    let row = match found.as_slice() {
        [] => {
            return Err(format!(
                "{wanted} has no method {method}{}; see dex_classes with 'class'",
                signature.unwrap_or_default()
            ))
        }
        [row] => *row,
        several => {
            let signatures: Vec<&str> = several.iter().map(|row| row.signature.as_str()).collect();
            return Err(format!(
                "{method} has {} overloads; pass 'signature': {}",
                several.len(),
                signatures.join(", ")
            ));
        }
    };
    if row.code_offset == 0 {
        return Err(format!(
            "{wanted}->{method}{} has no bytecode ({}){}",
            row.signature,
            row.access,
            if row.access.contains("native") {
                "; find its code with apk_native_links"
            } else {
                ""
            }
        ));
    }
    let body = named(name, dex.disassemble(row.code_offset))?;
    let total = body.instructions.len();
    let shown: Vec<_> = body
        .instructions
        .iter()
        .skip(page.offset)
        .take(page.limit)
        .collect();
    Ok(json!({
        "path": path,
        "dex": name,
        "class": wanted,
        "name": row.name,
        "signature": row.signature,
        "access": row.access,
        "registers": body.registers,
        "parameters": body.parameters,
        "total": total,
        "offset": page.offset,
        "returned": shown.len(),
        "truncated": page.offset + shown.len() < total,
        "instructions": shown,
        "handlers": body.handlers,
        "error": body.error,
    }))
}

/// Every instruction that uses a string, type, field or method.
pub fn xrefs(path: &str, kind: &str, text: &str, exact: bool, page: Page) -> Result<Value, String> {
    let target = match kind {
        "string" => Target::String,
        "type" => Target::Type,
        "field" => Target::Field,
        "method" => Target::Method,
        other => {
            return Err(format!(
                "'kind' must be string, method, field or type, got '{other}'"
            ))
        }
    };
    if text.is_empty() {
        return Err("'target' is empty".to_string());
    }
    let wanted = match (target, text.split_once("->")) {
        (Target::String, _) => text.to_string(),
        // `Cipher->getInstance`: a class without its package.
        (_, Some((class, member))) if !exact && !class.contains(['.', '/', ';']) => {
            format!("{class};->{member}")
        }
        (_, Some((class, member))) => format!("{}->{member}", descriptor(class)),
        (Target::Type, None) if exact => descriptor(text),
        (_, None) => text.replace('.', "/"),
    };
    let matches = |item: &str| {
        if exact {
            item == wanted
        } else {
            item.contains(&wanted)
        }
    };
    let images = images(path)?;
    let mut seen = 0;
    let mut rows: Vec<Value> = Vec::new();
    let mut truncated = false;
    for (name, bytes) in &images {
        let dex = named(name, Dex::parse(bytes))?;
        dex.references(target, &matches, &mut |reference| {
            if rows.len() >= page.limit {
                truncated = true;
                return false;
            }
            if page.holds(seen) {
                let mut row = json!(reference);
                row["dex"] = json!(name);
                row["target"] = json!(shortened(&reference.target));
                rows.push(row);
            }
            seen += 1;
            true
        })?;
        if truncated {
            break;
        }
    }
    Ok(json!({
        "path": path,
        "kind": kind,
        "target": wanted,
        "offset": page.offset,
        "returned": rows.len(),
        "truncated": truncated,
        "references": rows,
    }))
}
