//! Libraries whose relocations are packed (`RELR`, `APS2`) must read like the
//! plain one built from the same source: `fixtures_src/packed_relocs.cpp`.

mod common;

use elftrace::elf_parser::ElfContext;
use elftrace::emulator::{emulate_function, EmulationOptions};

const ARCHES: [&str; 4] = ["aarch64", "armv7a", "x86_64", "i686"];
const FORMS: [(&str, &[&str]); 4] = [
    ("plain", &[]),
    ("relr", &["RELR"]),
    ("aps2", &["APS2"]),
    ("both", &["RELR", "APS2"]),
];

fn each(mut check: impl FnMut(&str, &str, &[&str], ElfContext)) {
    for arch in ARCHES {
        for (form, packed) in FORMS {
            let path = common::fixture(&format!("packed_{arch}_{form}.so"));
            check(
                arch,
                &format!("{arch} {form}"),
                packed,
                ElfContext::open(&path).unwrap(),
            );
        }
    }
}

fn measure(ctx: &ElfContext, raw: &[u8], label: &str) {
    let address = common::functions(ctx)
        .into_iter()
        .find(|(name, _)| name == "measure")
        .unwrap()
        .1;
    let options = EmulationOptions {
        args: vec![3],
        ..Default::default()
    };
    let run = emulate_function(raw, address, &options).unwrap_or_else(|e| panic!("{label}: {e}"));
    // 5 + 3, 6 * 6 * 3 and the first letter of "charlie three".
    assert_eq!(
        run.return_value as u32,
        8 + 108 + u32::from(b'c'),
        "{label}: {:?}",
        run.stop_reason
    );
}

#[test]
fn every_form_is_read_and_named() {
    let mut plain = 0;
    each(|_, label, packed, ctx| {
        let obj = object::File::parse(&ctx.raw[..]).unwrap();
        let read = elftrace::relocs::read(&obj);
        assert_eq!(read.problem, None, "{label}");
        let found: Vec<_> = read
            .formats
            .iter()
            .filter(|f| matches!(**f, "RELR" | "APS2"))
            .copied()
            .collect();
        assert_eq!(found, packed, "{label}");
        if packed.is_empty() {
            plain = read.entries.len();
        }
        assert_eq!(read.entries.len(), plain, "{label}: the same slots");
    });
}

#[test]
fn vtables_and_native_methods_do_not_depend_on_the_form() {
    each(|_, label, _, ctx| {
        let report = elftrace::discovery::discover(&ctx, 1 << 20);
        for expected in ["vtable for Shape", "vtable for Square", "Square::vf0"] {
            assert!(
                report.vtables.iter().any(|(_, name)| name == expected),
                "{label}: {expected} in {:?}",
                report.vtables
            );
        }
        let names: Vec<String> = ctx
            .register_natives()
            .into_iter()
            .map(|(_, name, signature)| format!("{name}{signature}"))
            .collect();
        for expected in ["decodeKey(I)I", "openStore()I"] {
            assert!(
                names.iter().any(|name| name == expected),
                "{label}: {names:?}"
            );
        }
    });
}

#[test]
fn a_virtual_call_and_a_string_table_work_in_the_emulator() {
    each(|_, label, _, ctx| measure(&ctx, &ctx.raw, label));
}

/// Without section headers only the dynamic section says where the tables are.
#[test]
fn the_emulator_needs_no_section_headers() {
    each(|arch, label, _, ctx| {
        if !matches!(arch, "aarch64" | "x86_64") {
            return;
        }
        let mut raw = ctx.raw.to_vec();
        raw[0x28..0x30].fill(0); // e_shoff
        raw[0x3c..0x40].fill(0); // e_shnum, e_shstrndx
        measure(&ctx, &raw, label);
    });
}

#[test]
fn a_patch_the_loader_undoes_is_pointed_out() {
    let ctx = ElfContext::open(&common::fixture("packed_aarch64_aps2.so")).unwrap();
    let words = common::functions(&ctx)
        .into_iter()
        .find(|(name, _)| name == "words")
        .unwrap()
        .1;
    let note = |address, length| elftrace::relocs::effect_on_patch(&ctx.raw, address, length);
    assert!(note(words + 7, 1).unwrap().contains("will be lost"));
    assert!(note(words - 4, 8).is_some(), "it runs into the slot");
    let code = common::functions(&ctx)
        .into_iter()
        .find(|(name, _)| name == "measure")
        .unwrap()
        .1;
    assert_eq!(note(code, 4), None);

    let ctx = ElfContext::open(&common::fixture("packed_aarch64_relr.so")).unwrap();
    let words = common::functions(&ctx)
        .into_iter()
        .find(|(name, _)| name == "words")
        .unwrap()
        .1;
    let note = elftrace::relocs::effect_on_patch(&ctx.raw, words, 8).unwrap();
    assert!(note.contains("adds the load address"), "{note}");
}

/// A damaged table is reported, never a panic, and the rest is still read.
#[test]
fn damaged_tables_are_reported() {
    for form in ["relr", "aps2", "both"] {
        for arch in ARCHES {
            let raw = std::fs::read(common::fixture(&format!("packed_{arch}_{form}.so"))).unwrap();
            for at in 0..raw.len().min(0x600) {
                let mut bad = raw.clone();
                bad[at] ^= 0xff;
                if let Ok(obj) = object::File::parse(&bad[..]) {
                    let read = elftrace::relocs::read(&obj);
                    assert!(read.entries.len() <= bad.len());
                }
            }
        }
    }
    let mut raw = std::fs::read(common::fixture("packed_aarch64_aps2.so")).unwrap();
    let at = raw.windows(4).position(|w| w == b"APS2").unwrap();
    raw[at] = b'X';
    let obj = object::File::parse(&raw[..]).unwrap();
    let read = elftrace::relocs::read(&obj);
    assert!(read.problem.unwrap().contains("does not start with APS2"));
    assert_eq!(read.formats, ["APS2"]);
}
