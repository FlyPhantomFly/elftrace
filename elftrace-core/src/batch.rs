//! Batch triage of a folder of packages: one compact row per APK, so a sample
//! dump is read in a single call instead of one `apk_info` per file.
//!
//! Each row is the same pass `apk_info` runs — identity, SDK range, ABI list,
//! DEX counts, signing verdict and the manifest's reachability notes — trimmed
//! to what a first look needs. A file that fails to parse becomes a row with
//! `error` set rather than failing the whole batch.

use serde::Serialize;
use std::path::{Path, PathBuf};

/// Rows one batch reports at most; the caller can lower it, not raise it.
pub const MAX_ROWS: usize = 500;
/// Files above this are skipped: a sample folder can hold multi-gigabyte
/// games, and reading one would trade the whole batch for a single row.
pub const MAX_FILE: u64 = 512 << 20;
/// How deep a recursive scan walks; deeper trees are game asset dumps.
pub const MAX_DEPTH: usize = 8;

/// One package in the folder.
#[derive(Debug, Clone, Serialize)]
pub struct Row {
    /// Path relative to the scanned folder.
    pub file: String,
    pub size: u64,
    pub package_name: Option<String>,
    pub label: Option<String>,
    pub version_name: Option<String>,
    pub version_code: Option<i64>,
    pub min_sdk: Option<i64>,
    pub target_sdk: Option<i64>,
    pub abis: Vec<String>,
    pub dex_files: usize,
    pub classes: u64,
    pub native_libraries: usize,
    /// `verified`, `unverified`, `v1-unverified`, `unsupported` or `unsigned`.
    pub signing: String,
    pub schemes: Vec<String>,
    /// Products recognised by file names (packers, frameworks, ...).
    pub fingerprints: Vec<String>,
    /// App-level reachability notes (debuggable, allowBackup, cleartext).
    pub surface: Vec<String>,
    /// Components whose `concerns` list is non-empty.
    pub concerns: usize,
    pub error: Option<String>,
}

/// A folder's worth of rows.
///
/// `scanned` counts packages that matched the filter, `truncated` says `limit` cut
/// the list, and `skipped` names files too large to read.
#[derive(Debug, Clone, Serialize)]
pub struct Batch {
    pub directory: String,
    pub scanned: usize,
    pub returned: usize,
    pub truncated: bool,
    pub skipped: Vec<String>,
    pub rows: Vec<Row>,
}

/// An APK or a bundle of split APKs.
fn is_package(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ["apk", "apks", "xapk", "apkm"]
                .iter()
                .any(|known| ext.eq_ignore_ascii_case(known))
        })
}

/// Every package under `directory`, sorted, so the row order and the rows a
/// limit keeps are repeatable. Collecting all of them (instead of stopping at
/// a multiple of the limit) also means a filter cannot miss matching files
/// that happen to sit later in the directory.
fn collect(directory: &Path, recursive: bool) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![(directory.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let hidden = entry
                .file_name()
                .to_str()
                .map(|name| name.starts_with('.'))
                .unwrap_or(false);
            if hidden {
                continue;
            }
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => {
                    if recursive && depth < MAX_DEPTH {
                        pending.push((path, depth + 1));
                    }
                }
                Ok(kind) if kind.is_file() && is_package(&path) => found.push(path),
                _ => {}
            }
        }
    }
    found.sort();
    found
}

fn row_for(root: &Path, path: &Path) -> Result<Row, String> {
    let file = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .to_string();
    let meta = std::fs::metadata(path).map_err(|error| error.to_string())?;
    let size = meta.len();
    if size > MAX_FILE {
        return Err(format!("larger than {MAX_FILE} bytes, not read"));
    }
    let bytes = crate::elf_parser::RawImage::open(&path.to_string_lossy())
        .map_err(|error| error.to_string())?;
    let summary = crate::apk::summarize(&path.to_string_lossy(), &bytes)?;
    let (package, label, min_sdk, target_sdk, surface, concerns) = match &summary.manifest {
        Some(facts) => (
            facts.package.clone(),
            facts.label.clone(),
            facts.min_sdk,
            facts.target_sdk,
            facts.surface.clone(),
            facts
                .components
                .iter()
                .filter(|component| !component.concerns.is_empty())
                .count(),
        ),
        None => (None, None, None, None, Vec::new(), 0),
    };
    Ok(Row {
        file,
        size,
        package_name: package,
        label,
        version_name: summary.version_name.clone(),
        version_code: summary.version_code,
        min_sdk,
        target_sdk,
        abis: summary.abis.clone(),
        dex_files: summary.dex_files.len(),
        classes: summary.dex.iter().map(|dex| dex.classes as u64).sum(),
        native_libraries: summary.libraries.len(),
        signing: summary.signing.verdict.clone(),
        schemes: summary.signing.schemes.clone(),
        fingerprints: summary
            .fingerprints
            .iter()
            .map(|hit| hit.name.clone())
            .collect(),
        surface,
        concerns,
        error: summary.manifest_error.clone(),
    })
}

/// Scan a folder (optionally recursively) for APKs and split bundles
/// (`.apk`, `.apks`, `.xapk`, `.apkm`) and triage each.
///
/// `filter` is a case-insensitive substring of the relative path; `limit` is
/// clamped to `MAX_ROWS`.
pub fn scan(
    directory: &str,
    recursive: bool,
    filter: Option<&str>,
    limit: usize,
) -> Result<Batch, String> {
    let root = Path::new(directory);
    if !root.is_dir() {
        return Err(format!("'{directory}' is not a folder"));
    }
    let limit = limit.clamp(1, MAX_ROWS);
    let needle = filter
        .map(|text| text.to_lowercase())
        .filter(|text| !text.is_empty());
    let all: Vec<PathBuf> = collect(root, recursive)
        .into_iter()
        .filter(|path| match &needle {
            Some(needle) => path
                .to_string_lossy()
                .to_lowercase()
                .contains(needle.as_str()),
            None => true,
        })
        .collect();
    let scanned = all.len();
    let truncated = scanned > limit;
    let mut skipped = Vec::new();
    let mut rows = Vec::new();
    let todo = all.len().min(limit) as u64;
    for (done, path) in all.iter().take(limit).enumerate() {
        // An MCP client can cancel a long folder scan; the rows so far are lost
        // with it, which is what cancel means.
        crate::request::check()?;
        crate::request::progress(done as u64, todo, "scanning APKs");
        let file = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .to_string();
        match row_for(root, path) {
            Ok(row) => rows.push(row),
            Err(error) if error.contains("not read") => {
                skipped.push(format!("{file}: {error}"));
            }
            Err(error) => rows.push(Row {
                file,
                size: std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0),
                package_name: None,
                label: None,
                version_name: None,
                version_code: None,
                min_sdk: None,
                target_sdk: None,
                abis: Vec::new(),
                dex_files: 0,
                classes: 0,
                native_libraries: 0,
                signing: String::new(),
                schemes: Vec::new(),
                fingerprints: Vec::new(),
                surface: Vec::new(),
                concerns: 0,
                error: Some(error),
            }),
        }
    }
    Ok(Batch {
        directory: directory.to_string(),
        scanned,
        returned: rows.len(),
        truncated,
        skipped,
        rows,
    })
}
