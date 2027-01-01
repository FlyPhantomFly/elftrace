//! The `dex_*` MCP tools: questions about the bytecode of a whole package.
//!
//! [`crate::dex`] reads one image; this joins the images of an APK, a split
//! bundle or a bare `.dex`, and pages the answers.

use crate::dex::{descriptor, Dex, Target};
use crate::elf_parser::RawImage;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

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

/// DEX images as `(member name, bytes)`.
type Images = [(String, Vec<u8>)];

/// Unpacked bytecode held for one package. The largest apps have some 200 MB.
const MAX_DEX_BYTES: u64 = 512 * 1024 * 1024;

/// The DEX images a path holds, `held` bytes of others being in memory already.
pub(crate) fn images(path: &str, held: u64) -> Result<Vec<(String, Vec<u8>)>, String> {
    let raw = RawImage::open(path).map_err(|e| format!("cannot read '{path}': {e}"))?;
    if raw.starts_with(b"dex\n") {
        let name = path.rsplit('/').next().unwrap_or(path).to_string();
        return Ok(vec![(name, raw.to_vec())]);
    }
    let package = crate::apk::open(path, &raw)
        .map_err(|_| format!("'{path}' is neither a DEX file nor an APK"))?;
    let mut out = Vec::new();
    let entries = || package.entries.iter().filter(|entry| entry.kind == "dex");
    let total = entries().fold(held, |sum, entry| sum.saturating_add(entry.size));
    if total > MAX_DEX_BYTES {
        return Err(format!(
            "'{path}' has too much bytecode: {} MB unpacked, and at most {} MB are read",
            total >> 20,
            MAX_DEX_BYTES >> 20
        ));
    }
    for entry in entries() {
        crate::request::check()?;
        out.push((entry.name.clone(), crate::apk::extract(&raw, entry)?));
    }
    if out.is_empty() {
        return Err(format!("'{path}' has no classes*.dex"));
    }
    Ok(out)
}

/// The packages the app is browsing, unpacked once: inflating every DEX again
/// for each typed character or opened class takes seconds on a large app.
static SESSIONS: LazyLock<Mutex<HashMap<u64, Arc<Images>>>> = LazyLock::new(Mutex::default);
static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

fn sessions() -> MutexGuard<'static, HashMap<u64, Arc<Images>>> {
    SESSIONS.lock().unwrap_or_else(|p| p.into_inner())
}

/// Unpack the DEX files of one app and keep them until [`close`]. The splits
/// of an installed app are separate files, and most hold no code; with more
/// than one path a DEX is named `split.apk!/classes.dex`.
pub fn open(paths: &[&str]) -> Result<u64, String> {
    let mut found: Vec<(String, Vec<u8>)> = Vec::new();
    let mut problem = None;
    for path in paths {
        let held = found.iter().map(|(_, bytes)| bytes.len() as u64).sum();
        match images(path, held) {
            Ok(part) if paths.len() == 1 => found = part,
            Ok(part) => {
                let file = path.rsplit('/').next().unwrap_or(path);
                found.extend(
                    part.into_iter()
                        .map(|(name, bytes)| (format!("{file}!/{name}"), bytes)),
                );
            }
            Err(error) => {
                problem.get_or_insert(error);
            }
        }
        crate::request::check()?;
    }
    if found.is_empty() {
        return Err(problem.unwrap_or_else(|| "no package given".to_string()));
    }
    let id = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
    sessions().insert(id, found.into());
    Ok(id)
}

/// Forget an opened package. A query still running keeps its images alive.
pub fn close(session: u64) -> bool {
    sessions().remove(&session).is_some()
}

/// One question about an opened package.
#[derive(Debug, serde::Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Query {
    Classes {
        filter: String,
        offset: usize,
        limit: usize,
    },
    Class {
        class: String,
    },
    Strings {
        filter: String,
        offset: usize,
        limit: usize,
    },
    Code {
        class: String,
        method: String,
        signature: String,
        offset: usize,
        limit: usize,
    },
    Uses {
        kind: String,
        target: String,
        exact: bool,
        offset: usize,
        limit: usize,
    },
    /// What an edit would change, without keeping it.
    Patch {
        edit: crate::dex_patch::DexEdit,
    },
    /// The SHA-256 of each DEX image, to tell whether an edit kept from
    /// another day still belongs to this code.
    Hashes {},
}

/// Answer a JSON [`Query`] about an opened package.
pub fn answer(session: u64, query: &str) -> Result<Value, String> {
    let images = sessions()
        .get(&session)
        .cloned()
        .ok_or("the package is no longer open")?;
    let query: Query = serde_json::from_str(query).map_err(|e| format!("bad query: {e}"))?;
    let some = |text: &str| (!text.is_empty()).then(|| text.to_string());
    match query {
        Query::Classes {
            filter,
            offset,
            limit,
        } => classes_in(
            &images,
            some(&filter).as_deref(),
            None,
            Page { offset, limit },
        ),
        Query::Class { class } => classes_in(
            &images,
            None,
            Some(&class),
            Page {
                offset: 0,
                limit: 1,
            },
        ),
        Query::Strings {
            filter,
            offset,
            limit,
        } => strings_in(&images, some(&filter).as_deref(), Page { offset, limit }),
        Query::Code {
            class,
            method,
            signature,
            offset,
            limit,
        } => disasm_in(
            &images,
            &class,
            &method,
            some(&signature).as_deref(),
            Page { offset, limit },
        ),
        Query::Uses {
            kind,
            target,
            exact,
            offset,
            limit,
        } => xrefs_in(&images, &kind, &target, exact, Page { offset, limit }),
        Query::Patch { edit } => preview(&images, &edit),
        Query::Hashes {} => {
            let mut rows = Vec::new();
            for (name, image) in images.iter() {
                crate::request::check()?;
                rows.push(json!({"dex": name, "sha256": sha256(image)}));
            }
            Ok(json!({ "dexes": rows }))
        }
    }
}

/// The SHA-256 of a DEX image, in hex.
pub(crate) fn sha256(image: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(image);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The instructions an edit replaces and what takes their place.
pub(crate) fn preview(images: &Images, edit: &crate::dex_patch::DexEdit) -> Result<Value, String> {
    let (_, image) = images
        .iter()
        .find(|(name, _)| *name == edit.dex)
        .ok_or_else(|| format!("the package has no {}", edit.dex))?;
    if crate::jni_bridge::has_live_vm() {
        let json =
            serde_json::to_string(edit).map_err(|e| format!("cannot encode the edit: {e}"))?;
        let answer = crate::jni_bridge::java_dex_preview(image, &json)?;
        let mut value: Value =
            serde_json::from_str(&answer).map_err(|e| format!("bad preview reply: {e}"))?;
        value["dex"] = json!(edit.dex);
        return Ok(value);
    }
    let planned = crate::dex_patch::plan(image, edit)?;
    let mut after = image.clone();
    after[planned.at..planned.at + planned.bytes.len()].copy_from_slice(&planned.bytes);
    let range = planned.offset..planned.offset + planned.units;
    let shown = |bytes: &[u8]| -> Result<Vec<String>, String> {
        let dex = Dex::parse(bytes)?;
        let wanted = descriptor(&edit.class);
        let index = (0..dex.class_count())
            .find(|&i| dex.class_name(i).is_ok_and(|n| n == wanted))
            .ok_or("the class is gone")?;
        let (_, methods) = dex.outline(index)?;
        let method = methods
            .iter()
            .find(|m| m.name == edit.method && m.signature == edit.signature)
            .ok_or("the method is gone")?;
        Ok(dex
            .disassemble(method.code_offset)?
            .instructions
            .into_iter()
            .filter(|i| range.contains(&i.offset))
            .map(|i| {
                format!("{:04x}  {} {}", i.offset, i.mnemonic, i.operands)
                    .trim_end()
                    .to_string()
            })
            .collect())
    };
    Ok(json!({
        "dex": edit.dex,
        "offset": planned.offset,
        "before": shown(image)?,
        "after": shown(&after)?,
    }))
}

/// Write each DEX image that `edits` change, with them applied, into `dir`.
/// The answer names the image and the file it was written to.
/// A fresh `classesN.dex` name for an extra part split out of `base`.
pub(crate) fn next_dex_name(base: &str, taken: &std::collections::BTreeSet<String>) -> String {
    let (prefix, file) = match base.rsplit_once("!/") {
        Some((part, file)) => (format!("{part}!/"), file),
        None => (String::new(), base),
    };
    let number = |name: &str| -> Option<usize> {
        let rest = name.strip_prefix("classes")?.strip_suffix(".dex")?;
        if rest.is_empty() {
            Some(1)
        } else {
            rest.parse().ok()
        }
    };
    if number(file).is_none() {
        for index in 2usize.. {
            let candidate = format!("{prefix}{base}_{index}.dex");
            if !taken.contains(&candidate) {
                return candidate;
            }
        }
    }
    let mut highest = 1usize;
    for name in taken {
        if name.starts_with(&prefix) {
            if let Some(n) = number(&name[prefix.len()..]) {
                highest = highest.max(n);
            }
        }
    }
    format!("{prefix}classes{}.dex", highest + 1)
}

pub fn write_patched(
    session: u64,
    edits: &[crate::dex_patch::DexEdit],
    dir: &std::path::Path,
) -> Result<Value, String> {
    let images = sessions()
        .get(&session)
        .cloned()
        .ok_or("the package is no longer open")?;
    if let Some(unknown) = edits
        .iter()
        .find(|e| !images.iter().any(|(name, _)| *name == e.dex))
    {
        return Err(format!("the package has no {}", unknown.dex));
    }
    let mut files = Vec::new();
    let mut taken: std::collections::BTreeSet<String> =
        images.iter().map(|(name, _)| name.clone()).collect();
    for (index, (name, image)) in images.iter().enumerate() {
        let mine: Vec<&crate::dex_patch::DexEdit> =
            edits.iter().filter(|e| e.dex == *name).collect();
        if mine.is_empty() {
            continue;
        }
        crate::request::check()?;
        let parts = crate::dex_patch::apply_parts(image, &mine)?;
        let mut names = vec![name.clone()];
        while names.len() < parts.len() {
            let fresh = next_dex_name(name, &taken);
            taken.insert(fresh.clone());
            names.push(fresh);
        }
        for (part, part_name) in parts.into_iter().zip(names) {
            let suffix = if part_name == *name {
                format!("{index}")
            } else {
                format!("{index}_{}", files.len())
            };
            let path = dir.join(format!("patched{suffix}.dex"));
            std::fs::write(&path, part)
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
            files.push(json!({"dex": part_name, "path": path.to_string_lossy(), "add": part_name != *name}));
        }
    }
    Ok(json!({ "files": files }))
}

/// The answer of a `*_in` function with the file it is about.
fn with_path(path: &str, answer: Result<Value, String>) -> Result<Value, String> {
    let mut answer = answer?;
    answer["path"] = json!(path);
    Ok(answer)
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
    with_path(path, classes_in(&images(path, 0)?, filter, class, page))
}

fn classes_in(
    images: &Images,
    filter: Option<&str>,
    class: Option<&str>,
    page: Page,
) -> Result<Value, String> {
    if let Some(class) = class {
        let wanted = descriptor(class);
        let (name, dex, index) = find_class(images, &wanted)?;
        let (fields, methods) = named(name, dex.outline(index))?;
        let mut row = class_row(name, &dex, index)?;
        row["field_list"] = json!(fields);
        row["method_list"] = json!(methods);
        return Ok(json!({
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
    for (name, bytes) in images {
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

fn find_class<'a>(images: &'a Images, wanted: &str) -> Result<(&'a str, Dex<'a>, usize), String> {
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
    with_path(path, strings_in(&images(path, 0)?, filter, page))
}

fn strings_in(images: &Images, filter: Option<&str>, page: Page) -> Result<Value, String> {
    let needle = filter.map(str::to_lowercase);
    let mut total = 0;
    let mut rows = Vec::new();
    for (name, bytes) in images {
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

/// The Dalvik bytecode of one method, with the `edits` that `check` accepts
/// for their DEX made in memory. `edits` in the answer counts those of this method.
pub fn disasm(
    path: &str,
    class: &str,
    method: &str,
    signature: Option<&str>,
    page: Page,
    edits: &[crate::dex_patch::DexEdit],
    check: impl Fn(&str, &[u8]) -> Result<(), String>,
) -> Result<Value, String> {
    let mut images = images(path, 0)?;
    for (name, image) in &mut images {
        let mine: Vec<_> = edits.iter().filter(|edit| edit.dex == *name).collect();
        if !mine.is_empty() {
            check(name, image)?;
            let parts = crate::dex_patch::apply_parts(image, &mine)?;
            *image = parts.into_iter().next().unwrap_or_default();
        }
    }
    let mut answer = disasm_in(&images, class, method, signature, page)?;
    let here = edits.iter().filter(|edit| {
        answer["dex"] == edit.dex
            && answer["class"] == edit.class
            && answer["name"] == edit.method
            && answer["signature"] == edit.signature
    });
    answer["edits"] = json!(here.count());
    with_path(path, Ok(answer))
}

/// The DEX that owns `class`, by its member name, and the class descriptor.
pub(crate) fn locate_class<'a>(
    images: &'a Images,
    class: &str,
) -> Result<(&'a str, String), String> {
    let wanted = descriptor(class);
    for (name, image) in images {
        let dex = Dex::parse(image)?;
        for index in 0..dex.class_count() {
            if dex.class_name(index).is_ok_and(|n| n == wanted) {
                return Ok((name.as_str(), wanted));
            }
        }
    }
    Err(format!("the package has no class {wanted}"))
}

/// A method with bytecode: its DEX image, the class descriptor and the
/// method. An overloaded name needs its signature.
#[allow(clippy::type_complexity)]
pub(crate) fn find_method<'a>(
    images: &'a Images,
    class: &str,
    method: &str,
    signature: Option<&str>,
) -> Result<(&'a str, Dex<'a>, String, crate::dex::Method), String> {
    let wanted = descriptor(class);
    let (name, dex, index) = find_class(images, &wanted)?;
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
        [row] => (*row).clone(),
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
    Ok((name, dex, wanted, row))
}

fn disasm_in(
    images: &Images,
    class: &str,
    method: &str,
    signature: Option<&str>,
    page: Page,
) -> Result<Value, String> {
    let (name, dex, wanted, row) = find_method(images, class, method, signature)?;
    let body = named(name, dex.disassemble(row.code_offset))?;
    let total = body.instructions.len();
    let shown: Vec<_> = body
        .instructions
        .iter()
        .skip(page.offset)
        .take(page.limit)
        .collect();
    Ok(json!({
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
    with_path(path, xrefs_in(&images(path, 0)?, kind, text, exact, page))
}

fn xrefs_in(
    images: &Images,
    kind: &str,
    text: &str,
    exact: bool,
    page: Page,
) -> Result<Value, String> {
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
    let mut seen = 0;
    let mut rows: Vec<Value> = Vec::new();
    let mut truncated = false;
    for (name, bytes) in images {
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
        "kind": kind,
        "target": wanted,
        "offset": page.offset,
        "returned": rows.len(),
        "truncated": truncated,
        "references": rows,
    }))
}

#[cfg(test)]
mod tests {
    use super::next_dex_name;

    #[test]
    fn a_split_dex_gets_the_next_free_number_or_suffix() {
        let taken = |names: &[&str]| names.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            next_dex_name("classes.dex", &taken(&["classes.dex"])),
            "classes2.dex"
        );
        assert_eq!(
            next_dex_name(
                "classes2.dex",
                &taken(&["classes.dex", "classes2.dex", "classes4.dex"])
            ),
            "classes5.dex"
        );
        assert_eq!(
            next_dex_name(
                "base.apk!/classes.dex",
                &taken(&["base.apk!/classes.dex", "base.apk!/classes2.dex"])
            ),
            "base.apk!/classes3.dex"
        );
        assert_eq!(
            next_dex_name("gate.dex", &taken(&["gate.dex"])),
            "gate.dex_2.dex"
        );
        assert_eq!(
            next_dex_name("gate.dex", &taken(&["gate.dex", "gate.dex_2.dex"])),
            "gate.dex_3.dex"
        );
    }
}
