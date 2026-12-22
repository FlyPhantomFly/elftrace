//! `resources.arsc` parsing, against tables built here byte by byte so the
//! expected value of every lookup is known from the encoding, not from a
//! record taken off a real APK.

use elftrace::resources::{self, Value};

const TYPE_STRING: u8 = 0x03;
const TYPE_REFERENCE: u8 = 0x01;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_BOOLEAN: u8 = 0x12;

/// A UTF-16 string pool chunk (the encoding Android writes by default).
fn pool(strings: &[&str]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for text in strings {
        offsets.push(data.len() as u32);
        let units: Vec<u16> = text.encode_utf16().collect();
        data.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for unit in units {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }
    }
    pool_chunk(&offsets, data, 0)
}

/// A UTF-8 string pool chunk (flag bit 8, two-part lengths).
fn pool_utf8(strings: &[&str]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for text in strings {
        offsets.push(data.len() as u32);
        let bytes = text.as_bytes();
        let chars = text.chars().count();
        data.extend_from_slice(&length8(chars));
        data.extend_from_slice(&length8(bytes.len()));
        data.extend_from_slice(bytes);
        data.push(0);
        while data.len() % 4 != 0 {
            data.push(0);
        }
    }
    pool_chunk(&offsets, data, 1 << 8)
}

fn length8(value: usize) -> Vec<u8> {
    if value > 0x7F {
        vec![0x80 | ((value >> 8) as u8), (value & 0xFF) as u8]
    } else {
        vec![value as u8]
    }
}

fn pool_chunk(offsets: &[u32], data: Vec<u8>, flags: u32) -> Vec<u8> {
    let header = 28usize;
    let strings_start = header + offsets.len() * 4;
    let size = strings_start + data.len();
    let mut out = Vec::new();
    out.extend_from_slice(&0x0001u16.to_le_bytes());
    out.extend_from_slice(&(header as u16).to_le_bytes());
    out.extend_from_slice(&(size as u32).to_le_bytes());
    out.extend_from_slice(&(offsets.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&(strings_start as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for offset in offsets {
        out.extend_from_slice(&offset.to_le_bytes());
    }
    out.extend_from_slice(&data);
    out
}

/// One simple entry: an 8-byte `ResTable_entry` followed by a `Res_value`.
fn entry(kind: u8, data: u32) -> Vec<u8> {
    entry_keyed(kind, data, 0)
}

/// The same entry with an explicit key-pool index (its name).
fn entry_keyed(kind: u8, data: u32, key: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&key.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.push(0);
    out.push(kind);
    out.extend_from_slice(&data.to_le_bytes());
    out
}

fn type_chunk(
    type_id: u8,
    flags: u8,
    offsets: Vec<u8>,
    entry_count: u32,
    entries: Vec<u8>,
    localized: bool,
) -> Vec<u8> {
    let config_size = 28usize;
    let header = 20 + config_size;
    let entries_start = header + offsets.len();
    let size = entries_start + entries.len();
    let mut out = Vec::new();
    out.extend_from_slice(&0x0201u16.to_le_bytes());
    out.extend_from_slice(&(header as u16).to_le_bytes());
    out.extend_from_slice(&(size as u32).to_le_bytes());
    out.push(type_id);
    out.push(flags);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&(entries_start as u32).to_le_bytes());
    out.extend_from_slice(&(config_size as u32).to_le_bytes());
    out.extend_from_slice(&[0u8; 24]);
    if localized {
        // `language[2]` sits at config offset 8, i.e. byte 28 of the chunk.
        out[28] = b'e';
        out[29] = b'n';
    }
    out.extend_from_slice(&offsets);
    out.extend_from_slice(&entries);
    out
}

/// A plain (32-bit offset table) type chunk with the given entry values.
fn plain_type(type_id: u8, values: &[(u8, u32)], localized: bool) -> Vec<u8> {
    let mut entries = Vec::new();
    let mut offsets = Vec::new();
    for (kind, data) in values {
        offsets.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        entries.extend_from_slice(&entry(*kind, *data));
    }
    type_chunk(type_id, 0, offsets, values.len() as u32, entries, localized)
}

/// A plain type chunk whose entries carry key-pool indices, i.e. names.
fn plain_type_keyed(type_id: u8, values: &[(u8, u32, u32)], localized: bool) -> Vec<u8> {
    let mut entries = Vec::new();
    let mut offsets = Vec::new();
    for (kind, data, key) in values {
        offsets.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        entries.extend_from_slice(&entry_keyed(*kind, *data, *key));
    }
    type_chunk(type_id, 0, offsets, values.len() as u32, entries, localized)
}

fn package_chunk(id: u32, children: Vec<Vec<u8>>) -> Vec<u8> {
    package_chunk_parts(id, Vec::new(), Vec::new(), children)
}

/// A package chunk whose type and key string pools name its entries, the way a
/// real `resources.arsc` does.
fn package_chunk_named(
    id: u32,
    type_names: &[&str],
    keys: &[&str],
    children: Vec<Vec<u8>>,
) -> Vec<u8> {
    package_chunk_parts(id, pool(type_names), pool(keys), children)
}

fn package_chunk_parts(
    id: u32,
    type_pool: Vec<u8>,
    key_pool: Vec<u8>,
    children: Vec<Vec<u8>>,
) -> Vec<u8> {
    let header = 288usize;
    let type_strings = if type_pool.is_empty() { 0 } else { header };
    let key_strings = if key_pool.is_empty() {
        0
    } else {
        header + type_pool.len()
    };
    let mut body = Vec::new();
    body.extend_from_slice(&type_pool);
    body.extend_from_slice(&key_pool);
    for child in children {
        body.extend_from_slice(&child);
    }
    let size = header + body.len();
    let mut out = Vec::new();
    out.extend_from_slice(&0x0200u16.to_le_bytes());
    out.extend_from_slice(&(header as u16).to_le_bytes());
    out.extend_from_slice(&(size as u32).to_le_bytes());
    out.extend_from_slice(&id.to_le_bytes());
    let mut name = [0u8; 256];
    for (i, byte) in b"app".iter().enumerate() {
        name[i * 2] = *byte;
    }
    out.extend_from_slice(&name);
    out.extend_from_slice(&(type_strings as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(key_strings as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn table(chunks: Vec<Vec<u8>>) -> Vec<u8> {
    let header = 12usize;
    let body: Vec<u8> = chunks.concat();
    let size = header + body.len();
    let mut out = Vec::new();
    out.extend_from_slice(&0x0002u16.to_le_bytes());
    out.extend_from_slice(&(header as u16).to_le_bytes());
    out.extend_from_slice(&(size as u32).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

#[test]
fn resolves_a_string_and_follows_a_reference() {
    let strings = pool(&["Hello", "Unused"]);
    let types = plain_type(
        0x01,
        &[(TYPE_STRING, 0), (TYPE_REFERENCE, 0x7f01_0000)],
        false,
    );
    let bytes = table(vec![strings, package_chunk(0x7f, vec![types])]);
    let parsed = resources::parse(&bytes).expect("table parses");

    assert_eq!(
        parsed.get(0x7f01_0000),
        Some(Value::Str("Hello".to_string()))
    );
    // The second entry is a reference to the first: the lookup follows it.
    assert_eq!(parsed.text(0x7f01_0001).as_deref(), Some("Hello"));
    assert_eq!(parsed.entry_count(), 2);
}

#[test]
fn default_configuration_wins_over_a_localized_one() {
    let strings = pool(&["Default", "Localized"]);
    let default = plain_type(0x02, &[(TYPE_STRING, 0)], false);
    let localized = plain_type(0x02, &[(TYPE_STRING, 1)], true);
    let bytes = table(vec![strings, package_chunk(0x7f, vec![localized, default])]);
    let parsed = resources::parse(&bytes).expect("table parses");

    // Whichever chunk appears first, the all-zero configuration is chosen.
    assert_eq!(parsed.text(0x7f02_0000).as_deref(), Some("Default"));
}

#[test]
fn offset16_tables_are_read() {
    let strings = pool(&["Sixteen"]);
    let value = entry(TYPE_STRING, 0);
    // One slot at index 0, offset stored as words (0).
    let mut offsets = Vec::new();
    offsets.extend_from_slice(&0u16.to_le_bytes());
    let chunk = type_chunk(0x03, 0x02, offsets, 1, value, false);
    let bytes = table(vec![strings, package_chunk(0x7f, vec![chunk])]);
    let parsed = resources::parse(&bytes).expect("table parses");

    assert_eq!(parsed.text(0x7f03_0000).as_deref(), Some("Sixteen"));
}

#[test]
fn sparse_tables_are_read() {
    let strings = pool(&["Sparse"]);
    let value = entry(TYPE_STRING, 0);
    // Pair (index 5, word offset 0), terminated by 0xFFFF.
    let mut offsets = Vec::new();
    offsets.extend_from_slice(&5u16.to_le_bytes());
    offsets.extend_from_slice(&0u16.to_le_bytes());
    offsets.extend_from_slice(&0xFFFFu16.to_le_bytes());
    offsets.extend_from_slice(&0u16.to_le_bytes());
    let chunk = type_chunk(0x04, 0x01, offsets, 6, value, false);
    let bytes = table(vec![strings, package_chunk(0x7f, vec![chunk])]);
    let parsed = resources::parse(&bytes).expect("table parses");

    assert_eq!(parsed.text(0x7f04_0005).as_deref(), Some("Sparse"));
    assert_eq!(parsed.text(0x7f04_0000), None);
}

#[test]
fn integers_and_booleans_decode() {
    let types = plain_type(0x05, &[(TYPE_INT_DEC, 42), (TYPE_INT_BOOLEAN, 1)], false);
    let bytes = table(vec![package_chunk(0x7f, vec![types])]);
    let parsed = resources::parse(&bytes).expect("table parses");

    assert_eq!(parsed.get(0x7f05_0000), Some(Value::Int(42)));
    assert_eq!(parsed.get(0x7f05_0001), Some(Value::Bool(true)));
    // A non-string value is not text.
    assert_eq!(parsed.text(0x7f05_0000), None);
}

#[test]
fn utf8_string_pools_are_decoded() {
    let strings = pool_utf8(&["Amaze", "x"]);
    let types = plain_type(0x06, &[(TYPE_STRING, 0)], false);
    let bytes = table(vec![strings, package_chunk(0x7f, vec![types])]);
    let parsed = resources::parse(&bytes).expect("table parses");

    assert_eq!(parsed.text(0x7f06_0000).as_deref(), Some("Amaze"));
}

#[test]
fn a_cyclic_reference_returns_instead_of_looping() {
    let types = plain_type(0x07, &[(TYPE_REFERENCE, 0x7f07_0000)], false);
    let bytes = table(vec![package_chunk(0x7f, vec![types])]);
    let parsed = resources::parse(&bytes).expect("table parses");

    assert_eq!(parsed.get(0x7f07_0000), Some(Value::Ref(0x7f07_0000)));
}

#[test]
fn names_come_from_the_type_and_key_pools() {
    let strings = pool(&["Amaze", "Main"]);
    let types = plain_type_keyed(0x01, &[(TYPE_STRING, 0, 0), (TYPE_STRING, 1, 1)], false);
    let bytes = table(vec![
        strings,
        package_chunk_named(
            0x7f,
            &["string", "style"],
            &["app_name", "activity"],
            vec![types],
        ),
    ]);
    let parsed = resources::parse(&bytes).expect("table parses");

    let name = parsed
        .name_of(0x7f01_0000)
        .expect("the first entry is named");
    assert_eq!(name.package, "app");
    assert_eq!(name.type_name, "string");
    assert_eq!(name.name, "app_name");

    assert_eq!(parsed.id_of("string", "activity"), Some(0x7f01_0001));
    assert_eq!(parsed.id_of("string", "missing"), None);

    let listed = parsed.list(Some("APP"), Some("string"), 10);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, 0x7f01_0000);
    assert_eq!(listed[0].value, Some(Value::Str("Amaze".to_string())));
    assert!(parsed.list(Some("none"), None, 10).is_empty());
    assert!(parsed.list(None, Some("layout"), 10).is_empty());
    assert_eq!(parsed.list(None, None, 1).len(), 1);

    let counts = parsed.type_counts();
    assert_eq!(counts.get("string"), Some(&2));
}

#[test]
fn a_table_without_name_pools_still_resolves_values() {
    let strings = pool(&["Hello"]);
    let types = plain_type(0x01, &[(TYPE_STRING, 0)], false);
    let bytes = table(vec![strings, package_chunk(0x7f, vec![types])]);
    let parsed = resources::parse(&bytes).expect("table parses");

    assert_eq!(parsed.text(0x7f01_0000).as_deref(), Some("Hello"));
    assert!(parsed.name_of(0x7f01_0000).is_none());
    assert!(parsed.list(None, None, 10).is_empty());
}

#[test]
fn a_truncated_or_damaged_table_is_rejected_not_panicked() {
    let strings = pool(&["Hello"]);
    let types = plain_type(0x01, &[(TYPE_STRING, 0)], false);
    let bytes = table(vec![strings, package_chunk(0x7f, vec![types])]);

    for cut in 0..bytes.len() {
        let _ = resources::parse(&bytes[..cut]);
    }
    // Every offset word is the interesting input for a hostile package.
    for at in (0..bytes.len().saturating_sub(4)).step_by(7) {
        let mut damaged = bytes.clone();
        damaged[at..at + 4].copy_from_slice(&0xFFFF_FF00u32.to_le_bytes());
        let _ = resources::parse(&damaged);
    }
}

#[test]
fn a_type_chunk_with_type_id_zero_does_not_underflow() {
    let strings = pool(&["Hello"]);
    let types = plain_type(0x00, &[(TYPE_STRING, 0)], false);
    let bytes = table(vec![
        strings,
        package_chunk_named(0x7f, &["string"], &["hello"], vec![types]),
    ]);
    let parsed = resources::parse(&bytes).expect("table parses");
    assert_eq!(
        parsed.get(0x7f00_0000),
        Some(Value::Str("Hello".to_string()))
    );
    assert!(parsed.name_of(0x7f00_0000).is_none());
}

#[test]
fn compact_entries_are_read() {
    // Android 14's form: key u16, flags u16 (0x8 | type << 8), data u32.
    let compact = |key: u16, kind: u8, data: u32| {
        let mut out = key.to_le_bytes().to_vec();
        out.extend_from_slice(&(0x0008u16 | (kind as u16) << 8).to_le_bytes());
        out.extend_from_slice(&data.to_le_bytes());
        out
    };
    let entries = [compact(1, TYPE_STRING, 1), compact(0, 0x12, 1)].concat();
    let offsets = [0u32.to_le_bytes(), 8u32.to_le_bytes()].concat();
    let types = type_chunk(1, 0, offsets, 2, entries, false);
    let bytes = table(vec![
        pool(&["zero", "one"]),
        package_chunk_named(0x7f, &["string"], &["first", "second"], vec![types]),
    ]);
    let parsed = resources::parse(&bytes).expect("table parses");
    assert_eq!(parsed.text(0x7f01_0000).as_deref(), Some("one"));
    assert_eq!(parsed.name_of(0x7f01_0000).unwrap().name, "second");
    assert_eq!(parsed.get(0x7f01_0001), Some(Value::Bool(true)));
    assert_eq!(parsed.name_of(0x7f01_0001).unwrap().name, "first");
}

#[test]
fn one_bad_string_does_not_lose_the_table() {
    let mut strings = pool(&["bad", "good"]);
    // The first string's offset now points far outside the pool.
    strings[28..32].copy_from_slice(&0x00ff_0000u32.to_le_bytes());
    let types = plain_type(1, &[(TYPE_STRING, 0), (TYPE_STRING, 1)], false);
    let bytes = table(vec![strings, package_chunk(0x7f, vec![types])]);
    let parsed = resources::parse(&bytes).expect("table parses");
    assert_eq!(parsed.text(0x7f01_0001).as_deref(), Some("good"));
    assert_eq!(parsed.text(0x7f01_0000).as_deref(), Some(""));
}

#[test]
fn a_dynamic_reference_is_followed() {
    let types = plain_type(1, &[(TYPE_STRING, 0), (0x07, 0x7f01_0000)], false);
    let bytes = table(vec![pool(&["Hello"]), package_chunk(0x7f, vec![types])]);
    let parsed = resources::parse(&bytes).unwrap();
    assert_eq!(parsed.text(0x7f01_0001).as_deref(), Some("Hello"));
}

#[test]
fn manifest_references_resolve_through_the_table() {
    use elftrace::axml::{Attribute, Element, Value as Xml};
    let types = plain_type(1, &[(0x12, 1), (TYPE_STRING, 0)], false);
    let bytes = table(vec![pool(&["a.b;c.d"]), package_chunk(0x7f, vec![types])]);
    let parsed = resources::parse(&bytes).unwrap();
    let attribute = |name: &str, id: u32| Attribute {
        namespace: None,
        name: name.to_string(),
        resource_id: None,
        ignored: false,
        value: Xml::Reference(id),
    };
    let mut element = Element {
        name: "provider".to_string(),
        attributes: vec![
            attribute("exported", 0x7f01_0000),
            attribute("authorities", 0x7f01_0001),
            attribute("process", 0x7f09_0000),
        ],
        children: Vec::new(),
    };
    element.resolve(&|id| match parsed.get(id)? {
        Value::Str(text) => Some(Xml::Str(text)),
        Value::Bool(value) => Some(Xml::Bool(value)),
        _ => None,
    });
    assert_eq!(element.boolean("exported"), Some(true));
    assert_eq!(element.text("authorities").as_deref(), Some("a.b;c.d"));
    assert_eq!(element.text("process").as_deref(), Some("@0x7f090000"));
}

/// A `ResTable_map_entry`: `items` are `(key, type, data)`.
fn bag_entry(name: u32, parent: u32, items: &[(u32, u8, u32)]) -> Vec<u8> {
    let mut out = 16u16.to_le_bytes().to_vec();
    out.extend_from_slice(&1u16.to_le_bytes());
    for word in [name, parent, items.len() as u32] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    for (key, kind, data) in items {
        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(&[8, 0, 0, *kind]);
        out.extend_from_slice(&data.to_le_bytes());
    }
    out
}

fn bag_type(type_id: u8, entry: Vec<u8>, localized: bool) -> Vec<u8> {
    type_chunk(type_id, 0, vec![0; 4], 1, entry, localized)
}

#[test]
fn styles_arrays_and_plurals_are_read_as_bags() {
    let style = bag_entry(
        1,
        0x7f03_0009,
        &[
            (0x7f01_0000, 0x1c, 0xff11_2233),
            (0x0101_0098, 0x05, 16 << 8 | 1),
            (0x7f01_0000, 0x02, 0x7f01_0000),
            (0x7f01_0000, 0x06, 0x4000_0030),
        ],
    );
    let array = bag_entry(
        2,
        0,
        &[(0x0200_0000, TYPE_STRING, 0), (0x0200_0001, TYPE_STRING, 1)],
    );
    let plural = bag_entry(
        3,
        0,
        &[(0x0100_0006, TYPE_STRING, 0), (0x0100_0004, TYPE_STRING, 1)],
    );
    let bytes = table(vec![
        pool(&["one file", "many files"]),
        package_chunk_named(
            0x7f,
            &["attr", "array", "style", "plurals"],
            &["tint", "Theme", "choices", "files"],
            vec![
                plain_type_keyed(1, &[(TYPE_INT_DEC, 1, 0)], false),
                bag_type(2, array, false),
                bag_type(3, style, false),
                bag_type(4, plural, false),
            ],
        ),
    ]);
    let parsed = resources::parse(&bytes).expect("table parses");
    let rows = |id: u32| match parsed.get(id) {
        Some(Value::Bag(bag)) => bag
            .items
            .iter()
            .map(|item| format!("{}={}", parsed.item_name(item.key), item.value.display()))
            .collect::<Vec<_>>(),
        other => panic!("0x{id:08x} is {other:?}"),
    };
    assert_eq!(
        rows(0x7f03_0000),
        [
            "attr/tint=#ff112233",
            "0x01010098=16dp",
            "attr/tint=?0x7f010000",
            "attr/tint=50%"
        ]
    );
    assert_eq!(rows(0x7f02_0000), ["0=one file", "1=many files"]);
    assert_eq!(rows(0x7f04_0000), ["one=one file", "other=many files"]);
    let Some(Value::Bag(style)) = parsed.get(0x7f03_0000) else {
        unreachable!()
    };
    assert_eq!(style.parent, Some(0x7f03_0009));
}

#[test]
fn a_bag_keeps_the_default_configuration_and_refuses_a_false_count() {
    let bag = |data| bag_entry(0, 0, &[(0x0200_0000, TYPE_INT_DEC, data)]);
    let bytes = table(vec![package_chunk(
        0x7f,
        vec![bag_type(1, bag(7), true), bag_type(1, bag(8), false)],
    )]);
    let Some(Value::Bag(found)) = resources::parse(&bytes).unwrap().get(0x7f01_0000) else {
        panic!("no bag");
    };
    assert_eq!(found.items[0].value, Value::Int(8));

    let mut hostile = bag(7);
    hostile[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    let bytes = table(vec![package_chunk(0x7f, vec![bag_type(1, hostile, false)])]);
    assert_eq!(resources::parse(&bytes).unwrap().get(0x7f01_0000), None);
}
