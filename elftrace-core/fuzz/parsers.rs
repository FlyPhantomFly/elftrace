//! What each fuzz target feeds its input to. `tests/hostile_input_tests.rs`
//! includes this file too: it mutates the fixtures through the same functions
//! and replays every crasher in `tests/fixtures/crashers/`.
//!
//! Each function says whether the parser accepted the input.

use elftrace::elf_parser::ElfContext;

/// Everything the app does with a freshly opened library.
pub fn elf(bytes: &[u8]) -> bool {
    let Ok(ctx) = ElfContext::from_bytes(bytes.to_vec()) else {
        return false;
    };
    let _ = ctx.get_info();
    let _ = ctx.extract_strings();
    let report = elftrace::discover(&ctx, 1 << 20);
    let _ = elftrace::scan_security(&ctx);
    let _ = elftrace::calculate_entropy_report(&ctx);
    for function in report.functions.iter().take(4) {
        let _ = elftrace::get_hierarchy(&ctx, function.address);
        let _ = elftrace::find_callers_to(&ctx, function.address);
    }
    let _ = elftrace::relocs::effect_on_patch(bytes, 0, usize::MAX);
    for address in [0, 0x1000, u64::MAX] {
        let _ = ctx.get_section_name_for_vaddr(address);
        let _ = ctx.is_executable_address(address);
        let _ = ctx.enclosing_symbol(address);
        let _ = ctx.read_string_at(address, 64);
        let _ = ctx.vaddr_to_offset(address);
        let _ = ctx.offset_to_vaddr(address);
        let _ = ctx.get_string_at_vaddr(address);
    }
    true
}

pub fn apk(bytes: &[u8]) -> bool {
    let Ok(package) = elftrace::apk::open("m.apk", bytes) else {
        return false;
    };
    for entry in &package.entries {
        let _ = elftrace::apk::extract(bytes, entry);
    }
    let _ = elftrace::apk::summarize("m.apk", bytes);
    let _ = elftrace::apk::icon(&package, bytes);
    let _ = elftrace::link::links(bytes);
    let _ = elftrace::signing::signing(bytes, &package);
    true
}

pub fn manifest(bytes: &[u8]) -> bool {
    // The editable document reader/writer also runs on whatever manifest a
    // rebuild would parse, and its output must parse back cleanly.
    if let Ok(doc) = elftrace::axml::edit::BinaryXml::parse(bytes) {
        if let Ok(out) = doc.to_bytes() {
            let _ = elftrace::manifest::parse(&out);
            if let Ok(doc2) = elftrace::axml::edit::BinaryXml::parse(&out) {
                let _ = doc2.to_bytes();
            }
        }
    }
    elftrace::manifest::parse(bytes).is_ok()
}

pub fn resources(bytes: &[u8]) -> bool {
    if let Ok((out, _)) = elftrace::resources::add_xml_resource(
        bytes,
        "elftrace_fuzz_nsc",
        "res/xml/elftrace_fuzz_nsc.xml",
        "fuzz.pkg",
    ) {
        if let Ok(table) = elftrace::resources::parse(&out) {
            let _ = table.id_of("xml", "elftrace_fuzz_nsc");
        }
    }
    let Ok(table) = elftrace::resources::parse(bytes) else {
        return false;
    };
    let _ = table.type_counts();
    let _ = table.get(0x7f01_0000);
    true
}

pub fn dex(bytes: &[u8]) -> bool {
    let _ = elftrace::dex::integrity(bytes);
    let _ = elftrace::dex::string_literals(bytes);
    let _ = elftrace::dex::native_methods(bytes);
    let Ok(dex) = elftrace::dex::Dex::parse(bytes) else {
        return false;
    };
    for class in 0..dex.class_count().min(64) {
        let Ok((_, methods)) = dex.outline(class) else {
            continue;
        };
        for method in methods {
            let _ = dex.disassemble(method.code_offset);
        }
    }
    true
}

pub fn hermes(bytes: &[u8]) -> bool {
    let Ok(bundle) = elftrace::hermes::HermesBundle::open(bytes.to_vec(), "m.hbc") else {
        return false;
    };
    let _ = bundle.summary();
    let _ = bundle.functions(0, 20, "");
    let _ = bundle.strings(0, 20, "");
    for id in 0..4 {
        let _ = bundle.disasm(id);
        let _ = bundle.string_xrefs(id);
    }
    true
}
