//! Changing an app: `dex_patch`, `dex_patches` and `dex_undo` keep edits to
//! its bytecode for the session, and `apk_rebuild` writes a copy of the
//! package with them. The copy is never signed here: the key belongs to the
//! user and stays in the app.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::{
    address_arg, cache_key, dex_page, file_arg, lock_slot, optional_bool, optional_string,
    optional_usize, output_target, read_package, resolve_path, stamp_of, string_arg,
    write_file_with, Host, Locked,
};
use crate::apk::rewrite::{rewrite, Changes};
use crate::dex_patch::{Change, DexEdit};
use crate::manifest::ManifestEdits;

/// Edits one session may keep for a package.
const MAX_EDITS: usize = 1000;

/// The bytecode edits a session made to one package. The package itself is not
/// held: it is read again for each call, and `images` tells whether it is
/// still the one the edits were made for.
#[derive(Debug, Default)]
pub struct DexEdits {
    edits: Vec<DexEdit>,
    /// Each step with the edits it replaced, for `dex_undo`.
    steps: Vec<(DexEdit, Vec<DexEdit>)>,
    /// SHA-256 of every DEX image an edit was made to, by its name.
    images: BTreeMap<String, String>,
}

impl DexEdits {
    pub fn is_edited(&self) -> bool {
        !self.steps.is_empty()
    }

    pub fn len(&self) -> usize {
        self.edits.len()
    }

    pub fn rows(&self) -> Vec<Value> {
        self.edits.iter().map(row).collect()
    }

    fn check(&self, dex: &str, image: &[u8]) -> Result<(), String> {
        match self.images.get(dex) {
            Some(known) if *known != crate::dex_query::sha256(image) => Err(format!(
                "{dex} is not the file the edits were made to: the package changed since. \
                 close_file forgets the edits"
            )),
            _ => Ok(()),
        }
    }

    /// The other edits that `edit` takes the place of: the same instruction,
    /// or the whole method when one of them replaces the method.
    fn replaced_by(&self, edit: &DexEdit) -> Vec<DexEdit> {
        let clash = |other: &&DexEdit| {
            (&other.dex, &other.class, &other.method, &other.signature)
                == (&edit.dex, &edit.class, &edit.method, &edit.signature)
                && match (&other.change, &edit.change) {
                    (Change::Return { .. } | Change::Body { .. }, _)
                    | (_, Change::Return { .. } | Change::Body { .. }) => true,
                    (Change::Constant { at: a, .. }, Change::Constant { at: b, .. }) => a == b,
                    (Change::Branch { at: a }, Change::Branch { at: b }) => a == b,
                    (Change::Call { position: a, .. }, Change::Call { position: b, .. }) => a == b,
                    (Change::AddMethod { smali: a }, Change::AddMethod { smali: b })
                    | (Change::AddField { smali: a }, Change::AddField { smali: b })
                    | (Change::AddClass { smali: a }, Change::AddClass { smali: b }) => a == b,
                    _ => false,
                }
        };
        self.edits.iter().filter(clash).cloned().collect()
    }

    fn keep(&mut self, edit: DexEdit, sha256: String) -> usize {
        let replaced = self.replaced_by(&edit);
        self.edits.retain(|other| !replaced.contains(other));
        self.images.insert(edit.dex.clone(), sha256);
        self.edits.push(edit.clone());
        let count = replaced.len();
        self.steps.push((edit, replaced));
        count
    }

    fn undo(&mut self) -> Option<DexEdit> {
        let (edit, replaced) = self.steps.pop()?;
        self.edits.retain(|other| *other != edit);
        self.edits.extend(replaced);
        let edits = &self.edits;
        self.images
            .retain(|dex, _| edits.iter().any(|edit| edit.dex == *dex));
        Some(edit)
    }
}

/// An edit as the tools show it, with every key present.
fn row(edit: &DexEdit) -> Value {
    let (kind, at, value, smali, position, target) = match &edit.change {
        Change::Return { value } => ("return", None, Some(value.clone()), None, None, None),
        Change::Constant { at, value } => {
            ("constant", Some(*at), Some(value.clone()), None, None, None)
        }
        Change::Branch { at } => ("branch", Some(*at), None, None, None, None),
        Change::Body { smali } => ("body", None, None, Some(smali.clone()), None, None),
        Change::Call { position, target } => (
            "call",
            None,
            None,
            None,
            Some(position.clone()),
            Some(target.clone()),
        ),
        Change::AddMethod { smali } => ("add_method", None, None, Some(smali.clone()), None, None),
        Change::AddField { smali } => ("add_field", None, None, Some(smali.clone()), None, None),
        Change::AddClass { smali } => ("add_class", None, None, Some(smali.clone()), None, None),
    };
    json!({"dex": edit.dex, "class": edit.class, "method": edit.method,
           "signature": edit.signature, "kind": kind, "at": at, "value": value,
           "smali": smali, "position": position, "target": target})
}

impl Host {
    /// This session's bytecode edits to `path`, locked for this call; none
    /// when nothing was edited yet.
    fn dex_edits(&self, path: &str) -> Result<Option<Locked<DexEdits>>, String> {
        let key = cache_key(path, |key| self.dexes.holds(key))?;
        self.dexes
            .find_current(&key, DexEdits::is_edited)
            .map(|slot| lock_slot(slot, path))
            .transpose()
    }

    fn dex_edits_mut(&self, path: &str) -> Result<Locked<DexEdits>, String> {
        if let Some(edits) = self.dex_edits(path)? {
            return Ok(edits);
        }
        let key = cache_key(path, |key| self.dexes.holds(key))?;
        let stamp = stamp_of(&key);
        let slot = self
            .dexes
            .insert(key, stamp, DexEdits::default(), DexEdits::is_edited);
        lock_slot(slot, path)
    }
}

/// `value` as text; a model writes `true` or `7` as often as `"true"`.
fn value_arg(args: &Value) -> Result<String, String> {
    match args.get("value") {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(Value::Bool(value)) => Ok(value.to_string()),
        Some(Value::Number(number)) => Ok(number.to_string()),
        Some(_) => Err("'value' must be a text, a number, true or false".to_string()),
    }
}

fn smali_arg(args: &Value) -> Result<String, String> {
    if let Some(text) = args.get("smali").and_then(Value::as_str) {
        if !text.trim().is_empty() {
            return Ok(text.to_string());
        }
    }
    if let Some(text) = args.get("value").and_then(Value::as_str) {
        if !text.trim().is_empty() {
            return Ok(text.to_string());
        }
    }
    Err("this edit needs 'smali' with the smali text".to_string())
}

fn change_arg(args: &Value) -> Result<Change, String> {
    let at = || {
        let at = address_arg(args, "at")?;
        usize::try_from(at).map_err(|_| "'at' is too large".to_string())
    };
    let kind = string_arg(args, "kind")?;
    match kind.trim().to_ascii_lowercase().as_str() {
        "return" => Ok(Change::Return {
            value: value_arg(args)?,
        }),
        "constant" => {
            if args.get("value").is_none_or(Value::is_null) {
                return Err("a constant needs a 'value'".to_string());
            }
            Ok(Change::Constant {
                at: at()?,
                value: value_arg(args)?,
            })
        }
        "branch" => Ok(Change::Branch { at: at()? }),
        "body" => Ok(Change::Body {
            smali: smali_arg(args)?,
        }),
        "call" => Ok(Change::Call {
            position: string_arg(args, "position")?,
            target: string_arg(args, "target")?,
        }),
        "add_method" => Ok(Change::AddMethod {
            smali: smali_arg(args)?,
        }),
        "add_field" => Ok(Change::AddField {
            smali: smali_arg(args)?,
        }),
        "add_class" => Ok(Change::AddClass {
            smali: smali_arg(args)?,
        }),
        _ => Err(format!(
            "unknown kind '{kind}': use return, constant, branch, body, call, add_method, add_field or add_class"
        )),
    }
}

pub fn tool_dex_disasm(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let class = string_arg(args, "class")?;
    let method = string_arg(args, "method")?;
    let signature = optional_string(args, "signature").filter(|text| !text.is_empty());
    let page = dex_page(args, 1000, 20_000)?;
    let kept = host.dex_edits(&path)?;
    let edits = kept.as_ref().map(|kept| &kept.edits[..]).unwrap_or(&[]);
    crate::dex_query::disasm(
        &path,
        &class,
        &method,
        signature.as_deref(),
        page,
        edits,
        |dex, image| kept.as_ref().map_or(Ok(()), |kept| kept.check(dex, image)),
    )
    .map(|value| value.to_string())
}

pub fn tool_dex_patch(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let class = optional_string(args, "class").unwrap_or_default();
    let signature = optional_string(args, "signature").filter(|text| !text.is_empty());
    let change = change_arg(args)?;
    let dry_run = optional_bool(args, "dry_run", false);

    let images = crate::dex_query::images(&path, 0)?;
    let kind_name = string_arg(args, "kind")?.trim().to_ascii_lowercase();
    let edit = if kind_name == "add_class" {
        let chosen = optional_string(args, "dex")
            .filter(|text| !text.is_empty())
            .or_else(|| images.first().map(|(name, _)| name.clone()))
            .ok_or("the package has no DEX")?;
        if !images.iter().any(|(name, _)| *name == chosen) {
            return Err(format!("the package has no {chosen}"));
        }
        DexEdit {
            dex: chosen,
            class: optional_string(args, "class").unwrap_or_default(),
            method: String::new(),
            signature: String::new(),
            change,
        }
    } else if kind_name == "add_method" || kind_name == "add_field" {
        let (dex, class_desc) = crate::dex_query::locate_class(&images, &class)?;
        DexEdit {
            dex: dex.to_string(),
            class: class_desc,
            method: optional_string(args, "method").unwrap_or_default(),
            signature: optional_string(args, "signature").unwrap_or_default(),
            change,
        }
    } else {
        let method = string_arg(args, "method")?;
        let (dex, _, class, found) =
            crate::dex_query::find_method(&images, &class, &method, signature.as_deref())?;
        DexEdit {
            dex: dex.to_string(),
            class,
            method: found.name,
            signature: found.signature,
            change,
        }
    };
    let shown = crate::dex_query::preview(&images, &edit)?;
    let (_, image) = images
        .iter()
        .find(|(name, _)| *name == edit.dex)
        .ok_or("the DEX is gone")?;

    let mut reply = row(&edit);
    reply["path"] = json!(path);
    reply["offset"] = shown["offset"].clone();
    reply["before"] = shown["before"].clone();
    reply["after"] = shown["after"].clone();
    reply["dry_run"] = json!(dry_run);

    // What a rebuild will do later, so that it cannot fail on this edit.
    let together = |kept: &DexEdits| -> Result<Vec<DexEdit>, String> {
        kept.check(&edit.dex, image)?;
        let replaced = kept.replaced_by(&edit);
        let mut mine: Vec<&DexEdit> = kept
            .edits
            .iter()
            .filter(|other| other.dex == edit.dex && !replaced.contains(other))
            .collect();
        mine.push(&edit);
        crate::dex_patch::apply_parts(image, &mine)?;
        Ok(replaced)
    };
    let (replaced, count) = if dry_run {
        let none = DexEdits::default();
        let kept = host.dex_edits(&path)?;
        let kept = kept.as_deref().unwrap_or(&none);
        (together(kept)?.len(), kept.len())
    } else {
        let sha256 = crate::dex_query::sha256(image);
        let mut kept = host.dex_edits_mut(&path)?;
        together(&kept)?;
        if kept.steps.len() >= MAX_EDITS {
            return Err(format!(
                "this package has {MAX_EDITS} edits, the most a session keeps"
            ));
        }
        (kept.keep(edit.clone(), sha256), kept.len())
    };
    reply["replaced"] = json!(replaced);
    reply["edits"] = json!(count);
    Ok(reply.to_string())
}

pub fn tool_dex_patches(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let kept = host.dex_edits(&path)?;
    Ok(json!({
        "path": path,
        "count": kept.as_ref().map_or(0, |kept| kept.len()),
        "undo_depth": kept.as_ref().map_or(0, |kept| kept.steps.len()),
        "patches": kept.as_ref().map_or_else(Vec::new, |kept| kept.rows()),
    })
    .to_string())
}

pub fn tool_dex_undo(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let count = optional_usize(args, "count", 1)?.clamp(1, MAX_EDITS);
    let mut undone = Vec::new();
    let mut left = (0, 0);
    if let Some(mut kept) = host.dex_edits(&path)? {
        while undone.len() < count {
            let Some(edit) = kept.undo() else { break };
            undone.push(row(&edit));
        }
        left = (kept.len(), kept.steps.len());
    }
    Ok(json!({"path": path, "undone": undone, "edits": left.0, "undo_depth": left.1}).to_string())
}

/// New content by member name.
type Files = BTreeMap<String, Cow<'static, [u8]>>;

/// The files a call wants to put into the package: `files`, and the older
/// single `entry` with `source`.
fn files_arg(args: &Value) -> Result<Files, String> {
    let mut wanted: Vec<(String, String)> = Vec::new();
    let single = ["entry", "source"].map(|key| optional_string(args, key).unwrap_or_default());
    match single.each_ref().map(|text| text.is_empty()) {
        [true, true] => {}
        [false, false] => {
            let [entry, source] = single;
            wanted.push((entry, source));
        }
        _ => return Err("'entry' and 'source' go together".to_string()),
    }
    match args.get("files") {
        None | Some(Value::Null) => {}
        Some(Value::Array(rows)) => {
            for row in rows {
                let text = |key: &str| {
                    row.get(key)
                        .and_then(Value::as_str)
                        .filter(|text| !text.is_empty())
                        .map(str::to_string)
                        .ok_or_else(|| format!("every item of 'files' needs '{key}'"))
                };
                wanted.push((text("entry")?, text("source")?));
            }
        }
        Some(_) => return Err("'files' must be a list of {entry, source}".to_string()),
    }

    let mut files = BTreeMap::new();
    let mut total = 0u64;
    for (entry, source) in wanted {
        crate::request::check()?;
        let source = resolve_path(&source, "source")?;
        let unreadable = |e: std::io::Error| format!("cannot read '{source}': {e}");
        total += std::fs::metadata(&source).map_err(unreadable)?.len();
        if total > crate::apk::MAX_ENTRY {
            return Err(format!(
                "the new files are over the {} byte limit",
                crate::apk::MAX_ENTRY
            ));
        }
        let bytes = std::fs::read(&source).map_err(unreadable)?;
        if files.insert(entry.clone(), Cow::Owned(bytes)).is_some() {
            return Err(format!("'{entry}' is given twice"));
        }
    }
    Ok(files)
}

fn manifest_arg(args: &Value) -> Result<ManifestEdits, String> {
    const SWITCHES: [&str; 4] = ["debuggable", "cleartext", "exported", "trust_user_certs"];
    let switches = match args.get("manifest") {
        None | Some(Value::Null) => return Ok(ManifestEdits::default()),
        Some(Value::Object(switches)) => switches,
        Some(_) => return Err("'manifest' must be an object of switches".to_string()),
    };
    if let Some(unknown) = switches.keys().find(|key| !SWITCHES.contains(&&***key)) {
        return Err(format!(
            "'manifest' has no switch '{unknown}'. It takes: {}",
            SWITCHES.join(", ")
        ));
    }
    serde_json::from_value(Value::Object(switches.clone()))
        .map_err(|e| format!("a manifest switch is true or false: {e}"))
}

/// Removes a work file when the rebuild ends, however it ends.
struct WorkFile(PathBuf);

impl Drop for WorkFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn put(changes: &mut Files, name: String, bytes: Vec<u8>, by: &str) -> Result<(), String> {
    if changes.contains_key(&name) {
        return Err(format!(
            "'{name}' would be changed twice: by a file you pass and by {by}"
        ));
    }
    changes.insert(name, Cow::Owned(bytes));
    Ok(())
}

/// `path` is a DEX file on its own: a copy with the session's edits is all
/// there is to write. None for a package.
fn rebuild_dex(host: &Host, args: &Value, path: &str) -> Result<Option<String>, String> {
    let image = crate::elf_parser::RawImage::open(path)
        .map_err(|e| format!("cannot read '{path}': {e}"))?;
    if !image.starts_with(b"dex\n") {
        return Ok(None);
    }
    if ["files", "entry", "source", "manifest"]
        .iter()
        .any(|key| args.get(key).is_some_and(|value| !value.is_null()))
    {
        return Err("a DEX file has no members and no manifest; only dex_patch edits go in".into());
    }
    let kept = host
        .dex_edits(path)?
        .filter(|kept| kept.len() > 0)
        .ok_or("nothing to change: edit the bytecode with dex_patch first")?;
    for name in kept.images.keys() {
        kept.check(name, &image)?;
    }
    let edits: Vec<&DexEdit> = kept.edits.iter().collect();
    let parts = crate::dex_patch::apply_parts(&image, &edits)?;
    if parts.len() > 1 {
        return Err(format!(
            "the changes exceed a DEX limit and need {} DEX files; rebuild the app instead",
            parts.len()
        ));
    }
    let patched = parts.into_iter().next().unwrap_or_default();
    let stem = Path::new(path).file_stem().unwrap_or_default();
    let name = format!("{}_rebuilt.dex", stem.to_string_lossy());
    let out = optional_string(args, "out").unwrap_or_default();
    let output = super::write_output(Some(path), &out, &name, &patched)?;
    let names: Vec<&String> = kept.images.keys().collect();
    Ok(Some(
        json!({"output": output, "entries": names, "dex_edits": edits.len(), "manifest": [],
               "manifest_notes": [], "bytes": patched.len(), "removed": [], "signed": false,
               "note": "This is the DEX file alone. Put it into its app with apk_rebuild 'files'."})
        .to_string(),
    ))
}

pub fn tool_apk_rebuild(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let switches = manifest_arg(args)?;
    let mut all = Changes {
        replace: files_arg(args)?,
        ..Changes::default()
    };
    if let Some(reply) = rebuild_dex(host, args, &path)? {
        return Ok(reply);
    }
    let (package, bytes) = read_package(&path)?;

    let kept = host.dex_edits(&path)?;
    let mut dex_edits = 0;
    if let Some(kept) = &kept {
        for dex in kept.images.keys() {
            crate::request::check()?;
            let entry = package
                .entries
                .iter()
                .find(|entry| entry.name == *dex)
                .ok_or_else(|| format!("the package has no {dex} any more"))?;
            let image = crate::apk::extract(&bytes, entry)?;
            kept.check(dex, &image)?;
            let mine: Vec<&DexEdit> = kept.edits.iter().filter(|edit| edit.dex == *dex).collect();
            dex_edits += mine.len();
            let parts = crate::dex_patch::apply_parts(&image, &mine)?;
            let mut parts = parts.into_iter();
            if let Some(first) = parts.next() {
                put(&mut all.replace, dex.clone(), first, "dex_patch")?;
            }
            for extra in parts {
                let taken: BTreeSet<String> = package
                    .entries
                    .iter()
                    .map(|entry| entry.name.clone())
                    .chain(all.replace.keys().cloned())
                    .chain(all.add.keys().cloned())
                    .collect();
                let name = crate::dex_query::next_dex_name(dex, &taken);
                put(&mut all.add, name, extra, "dex_patch")?;
            }
        }
    }
    drop(kept);

    let bundle = !package.parts.is_empty();
    let mut lines = Vec::new();
    let mut notes = Vec::new();
    if !switches.is_empty() {
        let apks: Vec<(String, &[u8])> = if bundle {
            let parts = package.parts.iter();
            parts
                .map(|part| (part.name.clone(), part.bytes(&bytes)))
                .collect()
        } else {
            let name = path.rsplit('/').next().unwrap_or(&path);
            vec![(name.to_string(), &bytes[..])]
        };
        let plan = crate::manifest::edit::plan(&apks, &switches)?;
        for (index, changes) in plan.parts {
            let full = |member: String| match package.parts.get(index) {
                Some(part) => format!("{}!/{member}", part.name),
                None => member,
            };
            for (member, bytes) in changes.replacements {
                put(&mut all.replace, full(member), bytes, "'manifest'")?;
            }
            for (member, bytes) in changes.additions {
                put(&mut all.add, full(member), bytes, "'manifest'")?;
            }
        }
        lines = plan.diff.lines;
        notes = plan.diff.notes;
    }
    if all.is_empty() {
        return Err(if switches.is_empty() {
            "nothing to change: pass 'files' or 'manifest', or edit the bytecode with dex_patch first"
                .to_string()
        } else {
            "nothing to change: the manifest already has these settings".to_string()
        });
    }
    let entries: BTreeSet<String> = all.replace.keys().chain(all.add.keys()).cloned().collect();

    let input = Path::new(&path);
    let text = |part: Option<&std::ffi::OsStr>, or: &str| {
        part.map_or(or.to_string(), |text| text.to_string_lossy().into_owned())
    };
    let extension = if bundle {
        text(input.extension(), "apks")
    } else {
        "apk".to_string()
    };
    let out = optional_string(args, "out").unwrap_or_default();
    let name = format!("{}_rebuilt.{extension}", text(input.file_stem(), "app"));
    let target = output_target(Some(&path), &out, &name)?;

    // Each changed split goes to a file beside the result, not to memory: the
    // base of a large game is over a gigabyte.
    let mut removed = Vec::new();
    let mut work: Vec<(String, WorkFile)> = Vec::new();
    for part in &package.parts {
        let prefix = format!("{}!/", part.name);
        let take = |from: &mut Files| -> Files {
            let names: Vec<String> = from
                .keys()
                .filter(|name| name.starts_with(&prefix))
                .cloned()
                .collect();
            let member =
                |name: String| Some((name[prefix.len()..].to_string(), from.remove(&name)?));
            names.into_iter().filter_map(member).collect()
        };
        let changes = Changes {
            replace: take(&mut all.replace),
            add: take(&mut all.add),
        };
        if changes.is_empty() {
            continue;
        }
        if all.replace.contains_key(&part.name) {
            return Err(format!(
                "'{}' would be changed twice: as a whole and inside",
                part.name
            ));
        }
        let file = WorkFile(target.with_file_name(format!(
            ".elftrace-part-{}-{}.tmp",
            std::process::id(),
            super::new_session_id()
        )));
        let done = write_file_with(&file.0, |to| rewrite(part.bytes(&bytes), &changes, to))
            .map_err(|e| format!("{}: {e}", part.name))?;
        removed.extend(
            done.removed
                .into_iter()
                .map(|name| format!("{prefix}{name}")),
        );
        work.push((part.name.clone(), file));
    }
    let images = work
        .iter()
        .map(|(name, file)| {
            crate::elf_parser::RawImage::open(&file.0.to_string_lossy())
                .map_err(|e| format!("cannot read the new {name}: {e}"))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut outer = all;
    for ((name, _), image) in work.iter().zip(&images) {
        outer
            .replace
            .insert(name.clone(), Cow::Borrowed(&image[..]));
    }
    let rebuilt = write_file_with(&target, |to| rewrite(&bytes, &outer, to))?;
    removed.extend(rebuilt.removed);

    Ok(json!({
        "output": target.to_string_lossy(),
        "entries": entries,
        "dex_edits": dex_edits,
        "manifest": lines,
        "manifest_notes": notes,
        "bytes": rebuilt.bytes,
        "removed": removed,
        "signed": false,
        "note": if bundle {
            "The changed splits are unsigned: all splits have to be signed again with one key \
             before Android installs them. In ELFTrace the user opens this file and taps Rebuild \
             App. A copy signed with another key than the installed app only installs after that \
             app is uninstalled."
        } else {
            "The APK is unsigned: it has to be signed before Android installs it. In ELFTrace the \
             user opens this file and taps Rebuild App. A copy signed with another key than the \
             installed app only installs after that app is uninstalled."
        },
    })
    .to_string())
}
