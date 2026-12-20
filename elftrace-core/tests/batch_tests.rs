//! Folder batch triage: which files count as APKs, recursion, filter and
//! limit, and how a damaged file is reported.

use elftrace::batch;
use std::path::{Path, PathBuf};

/// A minimal stored-only zip, enough for `apk::open` to accept it.
fn zip_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = body.len() as u32;
        let mut local = Vec::new();
        local.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&0u32.to_le_bytes());
        local.extend_from_slice(&0u32.to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name.as_bytes());
        local.extend_from_slice(data);
        body.extend(local);

        central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let start = body.len() as u32;
    let mut out = body;
    let count = entries.len() as u16;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("elftrace-batch-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("temp folder");
        Self { root }
    }

    fn write(&self, relative: &str, bytes: &[u8]) -> PathBuf {
        let path = self.root.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("sub folder");
        }
        std::fs::write(&path, bytes).expect("write");
        path
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn scans_only_apks_at_the_top_level_in_name_order() {
    let fixture = Fixture::new("top");
    let apk = zip_with(&[("classes.dex", b"dex\n035\0")]);
    fixture.write("b.apk", &apk);
    fixture.write("a.apk", &apk);
    fixture.write("notes.txt", b"not a package");
    fixture.write("sub/c.apk", &apk);

    let batch =
        batch::scan(&fixture.path().to_string_lossy(), false, None, 50).expect("folder scans");
    let files: Vec<&str> = batch.rows.iter().map(|row| row.file.as_str()).collect();
    assert_eq!(files, vec!["a.apk", "b.apk"]);
    assert_eq!(batch.scanned, 2);
    assert_eq!(batch.returned, 2);
    assert!(!batch.truncated);
}

#[test]
fn a_recursive_scan_reaches_sub_folders() {
    let fixture = Fixture::new("deep");
    let apk = zip_with(&[("classes.dex", b"dex\n035\0")]);
    fixture.write("top.apk", &apk);
    fixture.write("samples/nested/deep.apk", &apk);

    let flat = batch::scan(&fixture.path().to_string_lossy(), false, None, 50).expect("flat");
    assert_eq!(flat.returned, 1);
    let deep = batch::scan(&fixture.path().to_string_lossy(), true, None, 50).expect("deep");
    assert_eq!(deep.returned, 2);
}

#[test]
fn filter_narrows_and_limit_truncates_without_hiding_the_count() {
    let fixture = Fixture::new("filter");
    let apk = zip_with(&[("classes.dex", b"dex\n035\0")]);
    fixture.write("Bank-alpha.apk", &apk);
    fixture.write("game.apk", &apk);
    fixture.write("bank-beta.apk", &apk);

    let filtered =
        batch::scan(&fixture.path().to_string_lossy(), false, Some("BANK"), 50).expect("filter");
    assert_eq!(filtered.returned, 2, "the filter is case-insensitive");

    let capped = batch::scan(&fixture.path().to_string_lossy(), false, None, 1).expect("limit");
    assert_eq!(capped.scanned, 3);
    assert_eq!(capped.returned, 1);
    assert!(capped.truncated, "a capped list must say so");
}

#[test]
fn a_low_limit_counts_and_keeps_the_first_names_deterministically() {
    let fixture = Fixture::new("many");
    let apk = zip_with(&[("classes.dex", b"dex\n035\0")]);
    // More files than the old internal stop (limit * 4) so the count must be
    // complete and the kept row the alphabetically first one.
    for index in (0..12).rev() {
        fixture.write(&format!("a{index:02}.apk"), &apk);
    }

    let batch = batch::scan(&fixture.path().to_string_lossy(), false, None, 1).expect("limit");
    assert_eq!(batch.scanned, 12);
    assert_eq!(batch.returned, 1);
    assert!(batch.truncated);
    assert_eq!(batch.rows[0].file, "a00.apk");
}

#[test]
fn a_damaged_apk_becomes_a_row_with_an_error() {
    let fixture = Fixture::new("damaged");
    fixture.write("broken.apk", b"PK\x03\x04 not really");

    let batch = batch::scan(&fixture.path().to_string_lossy(), false, None, 50).expect("scans");
    assert_eq!(batch.returned, 1);
    let row = &batch.rows[0];
    assert_eq!(row.file, "broken.apk");
    assert!(row.error.is_some(), "the failure belongs in the row");
    assert!(row.package_name.is_none());
}

#[test]
fn a_missing_folder_is_an_error_not_an_empty_list() {
    let error =
        batch::scan("/nonexistent/elftrace/samples", false, None, 50).expect_err("not a folder");
    assert!(error.contains("not a folder"), "{error}");
}
