//! Cross-layer string reference: shape classification, native string
//! extraction from a real ELF fixture, and the comparison itself.

use elftrace::apk;
use elftrace::cross;
use std::collections::{BTreeMap, BTreeSet};

const JNI_SO: &[u8] = include_bytes!("fixtures/jni_sample.so");

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|item| item.to_string()).collect()
}

#[test]
fn literals_are_classified_by_shape() {
    assert_eq!(cross::classify("https://api.example.com/v1"), "url");
    assert_eq!(cross::classify("http://10.0.0.1/"), "url");
    assert_eq!(cross::classify("192.168.100.200"), "ipv4");
    assert_eq!(cross::classify("Lcom/example/MainActivity;"), "class");
    assert_eq!(cross::classify("/data/local/tmp/payload"), "path");
    assert_eq!(
        cross::classify("0123456789abcdef0123456789abcdef01234567"),
        "key"
    );
    assert_eq!(cross::classify("Hello, world"), "other");
    // A descriptor without a slash is ordinary text, not a class.
    assert_eq!(cross::classify("Lfoo;"), "other");
}

#[test]
fn native_strings_are_read_from_a_real_elf() {
    let strings = cross::native_strings(JNI_SO);
    assert!(!strings.is_empty(), "the fixture carries string data");
    assert!(
        strings.iter().any(|text| text.contains("JNI_OnLoad")),
        "the JNI entry point name is present"
    );
    // Every string respects the minimum length.
    assert!(strings.iter().all(|text| text.len() >= cross::MIN_STRING));
}

#[test]
fn a_malformed_image_yields_no_strings_instead_of_failing() {
    assert!(cross::native_strings(b"not an elf at all").is_empty());
}

#[test]
fn shared_literals_name_the_libraries_that_carry_them() {
    let dex = set(&[
        "https://api.example.com/track",
        "Lcom/example/Secret;",
        "short",
    ]);
    let mut native = BTreeMap::new();
    native.insert(
        "lib/arm64-v8a/libapp.so".to_string(),
        set(&["https://api.example.com/track", "unrelated literal"]),
    );
    native.insert(
        "lib/arm64-v8a/libnet.so".to_string(),
        set(&["https://api.example.com/track"]),
    );

    let report = cross::compare(&dex, &native, None, None, 50);
    assert_eq!(report.shared, 1);
    let shared = report
        .strings
        .iter()
        .find(|row| row.text == "https://api.example.com/track")
        .expect("the url is reported");
    assert_eq!(shared.kind, "url");
    assert_eq!(
        shared.native,
        vec![
            "lib/arm64-v8a/libapp.so".to_string(),
            "lib/arm64-v8a/libnet.so".to_string()
        ]
    );

    // A literal shorter than the minimum is dropped, and a match is exact:
    // the DEX class descriptor is not "unrelated literal".
    assert!(report
        .strings
        .iter()
        .all(|row| row.text.len() >= cross::MIN_STRING));
    let other = report
        .strings
        .iter()
        .find(|row| row.text == "Lcom/example/Secret;")
        .expect("the class descriptor is reported");
    assert!(other.native.is_empty());
    assert_eq!(report.dex_strings, 3);
}

#[test]
fn kind_and_search_filters_narrow_the_rows() {
    let dex = set(&[
        "https://one.example/path",
        "https://two.example/path",
        "10.1.2.3",
        "Lcom/example/Thing;",
    ]);
    let native = BTreeMap::new();

    let urls = cross::compare(&dex, &native, None, Some(&["url".to_string()]), 50);
    assert_eq!(urls.strings.len(), 2);
    assert!(urls.strings.iter().all(|row| row.kind == "url"));

    let one = cross::compare(&dex, &native, Some("ONE."), None, 50);
    assert_eq!(one.strings.len(), 1);
    assert_eq!(one.strings[0].text, "https://one.example/path");

    let capped = cross::compare(&dex, &native, None, None, 2);
    assert_eq!(capped.strings.len(), 2);
    assert_eq!(capped.shared, 0);
}

#[test]
fn a_capped_report_says_so_instead_of_hiding_rows() {
    let dex = set(&[
        "https://one.example/path",
        "https://two.example/path",
        "10.1.2.3",
        "Lcom/example/Thing;",
    ]);
    let native = BTreeMap::new();

    let capped = cross::compare(&dex, &native, None, None, 2);
    assert_eq!(capped.returned, 2);
    assert!(capped.truncated, "four rows were matched, two returned");

    let whole = cross::compare(&dex, &native, None, None, 50);
    assert_eq!(whole.returned, 4);
    assert!(!whole.truncated);
}

/// The prefix pass: a literal the native side only holds as part of a longer
/// string, or that only starts with a native string, is reported separately
/// from an exact hit and never inflates `shared`.
mod prefix_pass {
    use super::*;

    #[test]
    fn a_literal_the_native_side_extends_is_reported_as_a_prefix() {
        let dex = set(&["https://api.example.com/v2"]);
        let mut native = BTreeMap::new();
        native.insert(
            "lib/arm64-v8a/libnet.so".to_string(),
            set(&["https://api.example.com/v2/beacon?id="]),
        );

        let report = cross::compare(&dex, &native, None, None, 50);
        assert_eq!(report.shared, 0, "no library carries the literal verbatim");
        assert_eq!(report.prefix, 1);
        let row = &report.strings[0];
        assert_eq!(row.via, "prefix");
        assert_eq!(
            row.fragment.as_deref(),
            Some("https://api.example.com/v2/beacon?id=")
        );
        assert_eq!(row.native, vec!["lib/arm64-v8a/libnet.so".to_string()]);
    }

    #[test]
    fn a_literal_that_starts_with_a_native_string_is_reported_too() {
        let dex = set(&["https://api.example.com/v1/user/%s"]);
        let mut native = BTreeMap::new();
        native.insert(
            "lib/arm64-v8a/libnet.so".to_string(),
            set(&["https://api.example.com/v1/user/"]),
        );

        let report = cross::compare(&dex, &native, None, None, 50);
        assert_eq!(report.shared, 0);
        assert_eq!(report.prefix, 1);
        let row = &report.strings[0];
        assert_eq!(row.via, "prefix");
        assert_eq!(
            row.fragment.as_deref(),
            Some("https://api.example.com/v1/user/%s"),
            "the literal is the longer side"
        );
        assert_eq!(row.native, vec!["lib/arm64-v8a/libnet.so".to_string()]);
    }

    #[test]
    fn prefix_matching_ignores_unrelated_text_and_short_or_plain_kinds() {
        let dex = set(&[
            // A path that only shares a directory with the native string, and
            // does not prefix it.
            "/data/local/tmp/x",
            // Plain words are never prefix-matched.
            "configuration",
        ]);
        let mut native = BTreeMap::new();
        native.insert(
            "lib/arm64-v8a/libapp.so".to_string(),
            set(&["/data/local/tmp/another/file", "configuration/with/more"]),
        );

        let report = cross::compare(&dex, &native, None, None, 50);
        assert_eq!(report.prefix, 0, "neither is an extension of the other");
        assert!(report.strings.iter().all(|row| row.via.is_empty()));
        assert!(report.strings.iter().all(|row| row.native.is_empty()));
    }
}

/// A CamelCase identifier classifies as `key` by accident (`…Key…`), and a
/// library's symbol table shares its prefix — that is noise, not a cross-layer
/// reference, so the prefix pass skips bare identifiers.
#[test]
fn a_bare_identifier_is_not_prefix_matched() {
    let dex = set(&["getEncodedPrivateKeyInfo"]);
    let mut native = BTreeMap::new();
    native.insert(
        "lib/arm64-v8a/libcrypto.so".to_string(),
        set(&["getEncodedPrivate"]),
    );

    let report = cross::compare(&dex, &native, None, None, 50);
    assert_eq!(report.prefix, 0);
    assert!(report.strings[0].native.is_empty());
}

/// Minimal stored-entry zip writer, which is all `apk::open` needs.
fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = body.len() as u32;
        let name_len = name.len() as u16;
        body.extend_from_slice(&0x04034b50u32.to_le_bytes());
        body.extend_from_slice(&20u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        body.extend_from_slice(&name_len.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(data);

        central.extend_from_slice(&0x02014b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = body.len() as u32;
    let cd_size = central.len() as u32;
    body.extend_from_slice(&central);
    body.extend_from_slice(&0x06054b50u32.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    body.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    body.extend_from_slice(&cd_size.to_le_bytes());
    body.extend_from_slice(&cd_offset.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body
}

fn sample_dex() -> Vec<u8> {
    std::fs::read("tests/fixtures/sample.dex").expect("read tests/fixtures/sample.dex")
}

#[test]
fn package_dex_literals_come_from_the_image_own_string_table() {
    let dex = sample_dex();
    let apk = zip_of(&[("classes.dex", &dex)]);
    let package = apk::open("sample.apk", &apk).expect("apk opens");
    let literals = cross::dex_strings(&package, &apk);
    assert!(literals.contains("Companion"), "literals: {literals:?}");
    assert!(literals.contains("<init>"), "literals: {literals:?}");
}

#[test]
fn a_broken_or_absent_dex_contributes_no_literals() {
    let apk = zip_of(&[
        ("classes.dex", b"dex\n035\0truncated".as_slice()),
        ("assets/notes.txt", b"plain text, not a dex".as_slice()),
    ]);
    let package = apk::open("sample.apk", &apk).expect("apk opens");
    assert!(cross::dex_strings(&package, &apk).is_empty());
}
