//! Adding a new `xml` resource to `resources.arsc` without changing existing
//! resources: plain, offset16/compact, sparse, multi-config, and hostile bytes.

mod common;

use elftrace::{apk, resources};
use std::panic::{catch_unwind, AssertUnwindSafe};

fn arsc_of(name: &str) -> Vec<u8> {
    let path = common::fixture(name);
    let bytes = std::fs::read(path).unwrap();
    let package = apk::open("m.apk", &bytes).unwrap();
    let entry = package
        .entries
        .iter()
        .find(|e| e.name == "resources.arsc")
        .expect("fixture has resources.arsc");
    apk::extract(&bytes, entry).unwrap()
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn u16_at(b: &[u8], o: usize) -> usize {
    u16::from_le_bytes([b[o], b[o + 1]]) as usize
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn put_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

/// Replace an inner package chunk, fixing package and table sizes.
fn replace_inner_type(arsc: &[u8], inner_at: usize, new_chunk: Vec<u8>) -> Vec<u8> {
    let table_hs = u16_at(arsc, 2);
    let table_size = u32_at(arsc, 4) as usize;
    let mut pos = table_hs;
    let mut out = Vec::new();
    out.extend_from_slice(&arsc[..table_hs]);
    while pos < table_size {
        let kind = u16_at(arsc, pos);
        let size = u32_at(arsc, pos + 4) as usize;
        if kind == 0x0200 && pos <= inner_at && inner_at < pos + size {
            let pkg_hs = u16_at(arsc, pos + 2);
            let inner_start = pos + pkg_hs;
            let mut pkg = Vec::new();
            pkg.extend_from_slice(&arsc[pos..inner_start]);
            let mut cur = inner_start;
            while cur < pos + size {
                let cs = u32_at(arsc, cur + 4) as usize;
                if cur == inner_at {
                    pkg.extend_from_slice(&new_chunk);
                } else {
                    pkg.extend_from_slice(&arsc[cur..cur + cs]);
                }
                cur += cs;
            }
            let pkg_len = pkg.len() as u32;
            put_u32(&mut pkg, 4, pkg_len);
            out.extend_from_slice(&pkg);
        } else {
            out.extend_from_slice(&arsc[pos..pos + size]);
        }
        pos += size;
    }
    let out_len = out.len() as u32;
    put_u32(&mut out, 4, out_len);
    out
}

#[test]
fn adds_first_xml_type_when_package_has_none() {
    let arsc = arsc_of("manifest_nsc_plain.apk");
    let before = resources::parse(&arsc).unwrap();
    assert!(before.id_of("xml", "anything").is_none());
    assert_eq!(before.entry_count(), 0);

    let (out, id) = resources::add_xml_resource(
        &arsc,
        "elftrace_network_security_config",
        "res/xml/elftrace_network_security_config.xml",
        "io.elftrace.fixture.nscplain",
    )
    .unwrap();
    assert_ne!(id & 0x00ff_0000, 0, "resource has a type id");
    let table = resources::parse(&out).unwrap();
    assert_eq!(
        table.text(id).as_deref(),
        Some("res/xml/elftrace_network_security_config.xml")
    );
    assert_eq!(
        table.id_of("xml", "elftrace_network_security_config"),
        Some(id)
    );

    // A second addition to a table we already extended works too.
    let (out2, id2) = resources::add_xml_resource(
        &out,
        "elftrace_second_xml",
        "res/xml/elftrace_second_xml.xml",
        "io.elftrace.fixture.nscplain",
    )
    .unwrap();
    assert_ne!(id, id2);
    let table2 = resources::parse(&out2).unwrap();
    assert_eq!(table2.id_of("xml", "elftrace_second_xml"), Some(id2));
    assert_eq!(
        table2.text(id).as_deref(),
        Some("res/xml/elftrace_network_security_config.xml")
    );
}

#[test]
fn adds_second_xml_entry_alongside_existing_ones() {
    let arsc = arsc_of("manifest_nsc_withxml.apk");
    let before = resources::parse(&arsc).unwrap();
    let file_paths_id = before.id_of("xml", "file_paths").unwrap();
    let (out, id) = resources::add_xml_resource(
        &arsc,
        "elftrace_nsc",
        "res/xml/elftrace_nsc.xml",
        "io.elftrace.fixture.test",
    )
    .unwrap();
    assert_ne!(id, file_paths_id);
    let after = resources::parse(&out).unwrap();
    assert_eq!(
        after.text(file_paths_id).as_deref(),
        Some("res/xml/file_paths.xml")
    );
    assert_eq!(after.text(id).as_deref(), Some("res/xml/elftrace_nsc.xml"));

    // Refuses a key name that is already used rather than duplicating a key.
    assert!(resources::add_xml_resource(
        &arsc,
        "file_paths",
        "res/xml/elftrace_nsc.xml",
        "io.elftrace.fixture.test"
    )
    .is_err());
}

#[test]
fn adds_to_offset16_and_compact_entry_type_chunks() {
    let arsc = arsc_of("manifest_nsc_compact.apk");
    let before = resources::parse(&arsc).unwrap();
    let fp = before.id_of("xml", "file_paths").unwrap();
    let op = before.id_of("xml", "other_paths").unwrap();
    assert_eq!(before.text(fp).as_deref(), Some("res/xml/file_paths.xml"));
    assert_eq!(before.text(op).as_deref(), Some("res/xml/other_paths.xml"));

    let (out, id) = resources::add_xml_resource(
        &arsc,
        "elftrace_nsc",
        "res/xml/elftrace_nsc.xml",
        "io.elftrace.fixture.test",
    )
    .unwrap();
    let after = resources::parse(&out).unwrap();
    assert_eq!(after.text(fp).as_deref(), Some("res/xml/file_paths.xml"));
    assert_eq!(after.text(op).as_deref(), Some("res/xml/other_paths.xml"));
    assert_eq!(after.text(id).as_deref(), Some("res/xml/elftrace_nsc.xml"));
    assert_eq!(
        after.id_of("xml", "app_name"),
        before.id_of("xml", "app_name")
    );
}

#[test]
fn adds_to_sparse_type_chunks_with_holes() {
    // Build a sparse xml type chunk from the compact fixture's xml type,
    // keeping only entry index 0 in the sparse pairs (slot 1 is a sparse hole).
    let base = arsc_of("manifest_nsc_compact.apk");
    let mut pos = u16_at(&base, 2);
    let table_size = u32_at(&base, 4) as usize;
    let mut target_at = None;
    while pos < table_size {
        let kind = u16_at(&base, pos);
        let size = u32_at(&base, pos + 4) as usize;
        if kind == 0x0200 {
            let phs = u16_at(&base, pos + 2);
            let mut cur = pos + phs;
            while cur < pos + size {
                let cs = u32_at(&base, cur + 4) as usize;
                if u16_at(&base, cur) == 0x0201 && base[cur + 8] == 2 {
                    target_at = Some(cur);
                }
                cur += cs;
            }
        }
        pos += size;
    }
    let at = target_at.unwrap();
    let header = u16_at(&base, at + 2);
    let old_entries_start = u32_at(&base, at + 16) as usize;
    let size = u32_at(&base, at + 4) as usize;
    // Only include entry index 0 in sparse pairs (slot 1 omitted -> sparse hole).
    let off0 = u16_at(&base, at + header) * 4; // compact chunk is offset16
    assert!(off0 != 0xFFFF * 4);
    let new_entries_start = align4(header + 4);
    let old_data = &base[at + old_entries_start..at + size];
    let mut chunk = vec![0u8; new_entries_start + old_data.len()];
    chunk[..header].copy_from_slice(&base[at..at + header]);
    chunk[2..4].copy_from_slice(&(header as u16).to_le_bytes());
    chunk[9] = 0x01; // FLAG_SPARSE
    put_u32(&mut chunk, 12, 1); // one sparse pair
    put_u32(&mut chunk, 16, new_entries_start as u32);
    chunk[header..header + 2].copy_from_slice(&0u16.to_le_bytes()); // entry idx 0
    chunk[header + 2..header + 4].copy_from_slice(&((off0 / 4) as u16).to_le_bytes());
    chunk[new_entries_start..].copy_from_slice(old_data);
    let chunk_len = chunk.len() as u32;
    put_u32(&mut chunk, 4, chunk_len);

    let sparse_arsc = replace_inner_type(&base, at, chunk);
    let sparse_table = resources::parse(&sparse_arsc).unwrap();
    let fp = sparse_table.id_of("xml", "file_paths").unwrap();
    assert_eq!(
        sparse_table.text(fp).as_deref(),
        Some("res/xml/file_paths.xml")
    );

    let (out, id) = resources::add_xml_resource(
        &sparse_arsc,
        "elftrace_nsc",
        "res/xml/elftrace_nsc.xml",
        "io.elftrace.fixture.test",
    )
    .unwrap();
    let after = resources::parse(&out).unwrap();
    assert_eq!(after.text(fp).as_deref(), Some("res/xml/file_paths.xml"));
    assert_eq!(after.text(id).as_deref(), Some("res/xml/elftrace_nsc.xml"));
}

#[test]
fn pads_non_default_type_configurations_with_no_entry_slots() {
    let arsc = arsc_of("manifest_nsc_withxml.apk");
    let mut pos = u16_at(&arsc, 2);
    let table_size = u32_at(&arsc, 4) as usize;
    let mut xml_type_at = None;
    while pos < table_size {
        let kind = u16_at(&arsc, pos);
        let size = u32_at(&arsc, pos + 4) as usize;
        if kind == 0x0200 {
            let phs = u16_at(&arsc, pos + 2);
            let mut cur = pos + phs;
            while cur < pos + size {
                let cs = u32_at(&arsc, cur + 4) as usize;
                if u16_at(&arsc, cur) == 0x0201 && arsc[cur + 8] == 1 {
                    xml_type_at = Some(cur);
                }
                cur += cs;
            }
        }
        pos += size;
    }
    let at = xml_type_at.unwrap();
    let size = u32_at(&arsc, at + 4) as usize;
    // Make a non-default configuration chunk (mcc = 310 at config offset 4,
    // config starts at inner offset 20 -> chunk offset 24).
    let mut non_default = arsc[at..at + size].to_vec();
    non_default[24] = 0x36; // non-zero config bytes
    non_default[25] = 0x01;
    let mut combined = non_default;
    combined.extend_from_slice(&arsc[at..at + size]);
    let with_two = replace_inner_type(&arsc, at, combined);
    assert!(resources::parse(&with_two).is_ok());

    let (out, id) = resources::add_xml_resource(
        &with_two,
        "elftrace_nsc",
        "res/xml/elftrace_nsc.xml",
        "io.elftrace.fixture.test",
    )
    .unwrap();
    let after = resources::parse(&out).unwrap();
    assert_eq!(after.text(id).as_deref(), Some("res/xml/elftrace_nsc.xml"));
    let fp = after.id_of("xml", "file_paths").unwrap();
    assert_eq!(after.text(fp).as_deref(), Some("res/xml/file_paths.xml"));
}

#[test]
fn package_count_at_u32_max_is_refused_not_an_overflow() {
    let mut arsc = vec![0u8; 12];
    arsc[0..2].copy_from_slice(&0x0002u16.to_le_bytes());
    arsc[2..4].copy_from_slice(&12u16.to_le_bytes());
    arsc[4..8].copy_from_slice(&12u32.to_le_bytes());
    arsc[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    let error = resources::add_xml_resource(
        &arsc,
        "elftrace_nsc",
        "res/xml/elftrace_nsc.xml",
        "fuzz.pkg",
    )
    .unwrap_err();
    assert!(error.contains("package count"), "{error}");
}

#[test]
fn mutated_resource_tables_never_panic_when_adding() {
    let base = arsc_of("manifest_nsc_withxml.apk");
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    for round in 0..1500 {
        let mut m = base.clone();
        let edits = 1 + (next() % 6) as usize;
        for _ in 0..edits {
            let at = (next() as usize) % m.len();
            m[at] = (next() & 0xff) as u8;
        }
        if round % 10 == 0 {
            m.truncate((next() as usize) % (base.len() + 1));
        }
        let ok = catch_unwind(AssertUnwindSafe(|| {
            let _ = resources::add_xml_resource(
                &m,
                "elftrace_nsc",
                "res/xml/elftrace_nsc.xml",
                "io.elftrace.fixture.test",
            );
        }));
        assert!(ok.is_ok(), "panicked on mutant {round}");
    }
}

fn assert_all_type_chunks_valid(arsc: &[u8]) {
    let mut pos = u16_at(arsc, 2);
    let table_size = u32_at(arsc, 4) as usize;
    while pos < table_size {
        let size = u32_at(arsc, pos + 4) as usize;
        if u16_at(arsc, pos) == 0x0200 {
            let phs = u16_at(arsc, pos + 2);
            let mut cur = pos + phs;
            while cur < pos + size {
                let cs = u32_at(arsc, cur + 4) as usize;
                if u16_at(arsc, cur) == 0x0201 {
                    let ec = u32_at(arsc, cur + 12);
                    let es = u32_at(arsc, cur + 16) as usize;
                    if ec != 0 {
                        assert!(
                            es + 8 <= cs,
                            "type chunk has entryCount={ec} but entriesStart={es} > size-8={}",
                            cs - 8
                        );
                    }
                }
                cur += cs;
            }
        }
        pos += size;
    }
}

#[test]
fn pad_no_entry_on_zero_entry_chunk_still_satisfies_aosp_layout_check() {
    let base = arsc_of("manifest_nsc_withxml.apk");
    // Find the xml type chunk (id = 1, 0x0201).
    let mut pos = u16_at(&base, 2);
    let table_size = u32_at(&base, 4) as usize;
    let mut at = None;
    while pos < table_size {
        let size = u32_at(&base, pos + 4) as usize;
        if u16_at(&base, pos) == 0x0200 {
            let phs = u16_at(&base, pos + 2);
            let mut cur = pos + phs;
            while cur < pos + size {
                let cs = u32_at(&base, cur + 4) as usize;
                if u16_at(&base, cur) == 0x0201 && base[cur + 8] == 1 {
                    at = Some(cur);
                }
                cur += cs;
            }
        }
        pos += size;
    }
    let at = at.unwrap();
    let header = u16_at(&base, at + 2);
    // Build a second non-default `type` chunk with entryCount = 0 and entriesStart == size.
    let size0 = header; // header is 84 (multiple of 4)
    let mut empty_type = vec![0u8; size0];
    empty_type[..header].copy_from_slice(&base[at..at + header]);
    put_u32(&mut empty_type, 4, size0 as u32);
    empty_type[9] = 0;
    put_u32(&mut empty_type, 12, 0); // entryCount = 0
    put_u32(&mut empty_type, 16, size0 as u32); // entriesStart == size
                                                // Make its config non-default (mcc bytes at 24..25 non-zero).
    empty_type[24] = 1;

    // Replace original type chunk with `non_default_empty + original_default`? Keep original
    // default chunk first so default_pos finds the FIRST chunk, and empty non-default SECOND.
    let orig_chunk = &base[at..at + u32_at(&base, at + 4) as usize];
    let mut pair = orig_chunk.to_vec();
    pair.extend_from_slice(&empty_type);
    let two_chunks = replace_inner_type(&base, at, pair);
    assert_all_type_chunks_valid(&two_chunks);

    let (out, id) = resources::add_xml_resource(
        &two_chunks,
        "elftrace_nsc",
        "res/xml/elftrace_nsc.xml",
        "io.elftrace.fixture.test",
    )
    .unwrap();
    assert_all_type_chunks_valid(&out);
    let after = resources::parse(&out).unwrap();
    assert_eq!(after.text(id).as_deref(), Some("res/xml/elftrace_nsc.xml"));
}

#[test]
fn only_locale_qualified_xml_chunks_get_a_fresh_default_chunk_for_new_entry() {
    let base = arsc_of("manifest_nsc_withxml.apk");
    let mut pos = u16_at(&base, 2);
    let table_size = u32_at(&base, 4) as usize;
    let mut at = None;
    while pos < table_size {
        let size = u32_at(&base, pos + 4) as usize;
        if u16_at(&base, pos) == 0x0200 {
            let phs = u16_at(&base, pos + 2);
            let mut cur = pos + phs;
            while cur < pos + size {
                let cs = u32_at(&base, cur + 4) as usize;
                if u16_at(&base, cur) == 0x0201 && base[cur + 8] == 1 {
                    at = Some(cur);
                }
                cur += cs;
            }
        }
        pos += size;
    }
    let at = at.unwrap();
    let size = u32_at(&base, at + 4) as usize;
    let mut locale_only = base[at..at + size].to_vec();
    // Set non-zero config bytes (e.g. mcc = 250 -> offset 24 non-zero) so chunk is NOT default.
    locale_only[24] = 250;
    locale_only[25] = 0;
    let fr_arsc = replace_inner_type(&base, at, locale_only);
    assert_all_type_chunks_valid(&fr_arsc);

    let (out, id) = resources::add_xml_resource(
        &fr_arsc,
        "elftrace_nsc",
        "res/xml/elftrace_nsc.xml",
        "io.elftrace.fixture.test",
    )
    .unwrap();
    assert_all_type_chunks_valid(&out);
    let after = resources::parse(&out).unwrap();
    assert_eq!(after.text(id).as_deref(), Some("res/xml/elftrace_nsc.xml"));
    assert_eq!(after.id_of("xml", "elftrace_nsc"), Some(id));
    // Existing file_paths resource kept its id and value.
    let before = resources::parse(&base).unwrap();
    let fp = before.id_of("xml", "file_paths").unwrap();
    assert_eq!(after.id_of("xml", "file_paths"), Some(fp));
}

#[test]
fn eight_byte_type_and_typespec_chunks_at_end_of_arsc_never_panic() {
    let base = arsc_of("manifest_nsc_withxml.apk");
    // Find last inner chunk in package and append two 8-byte (headerSize=8, size=8) 0x0202 / 0x0201 chunks.
    let mut pos = u16_at(&base, 2);
    let table_size = u32_at(&base, 4) as usize;
    let mut last_inner = None;
    while pos < table_size {
        let size = u32_at(&base, pos + 4) as usize;
        if u16_at(&base, pos) == 0x0200 {
            let phs = u16_at(&base, pos + 2);
            let mut cur = pos + phs;
            while cur < pos + size {
                last_inner = Some(cur);
                cur += u32_at(&base, cur + 4) as usize;
            }
        }
        pos += size;
    }
    let at = last_inner.unwrap();
    let mut combined = base[at..at + u32_at(&base, at + 4) as usize].to_vec();
    // 8-byte typeSpec chunk with headerSize = 8 (id byte at offset 8 is one past its end).
    combined.extend_from_slice(&[0x02, 0x02, 8, 0, 8, 0, 0, 0]);
    // 8-byte type chunk with headerSize = 8.
    combined.extend_from_slice(&[0x01, 0x02, 8, 0, 8, 0, 0, 0]);
    let hostile = replace_inner_type(&base, at, combined);
    let res = catch_unwind(AssertUnwindSafe(|| {
        let _ = resources::add_xml_resource(
            &hostile,
            "elftrace_nsc",
            "res/xml/elftrace_nsc.xml",
            "io.elftrace.fixture.test",
        );
    }));
    assert!(
        res.is_ok(),
        "add_xml_resource panicked on 8-byte type chunks"
    );
}
