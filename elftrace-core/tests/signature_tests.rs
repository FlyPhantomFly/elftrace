//! Signature matching: masking of link-dependent immediates, and the
//! build → strip → identify round trip on a committed fixture.

use elftrace::elf_parser::ElfContext;
use elftrace::signatures;

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{}", env!("CARGO_MANIFEST_DIR"), name)
}

#[test]
fn branch_immediates_are_masked() {
    // bl 0x1010 / bl 0x2ff0 differ only in the displacement.
    let a = 0x9400_0404u32.to_le_bytes(); // bl +0x1010
    let b = 0x9400_0bfcu32.to_le_bytes(); // bl +0x2ff0
    assert_eq!(
        signatures::mask_relocatable("aarch64", &a),
        signatures::mask_relocatable("aarch64", &b),
        "same instruction at a different link address must hash the same"
    );
    // Different opcode stays different.
    let c = 0xd503_201fu32.to_le_bytes(); // nop
    assert_ne!(
        signatures::mask_relocatable("aarch64", &a),
        signatures::mask_relocatable("aarch64", &c)
    );
}

#[test]
fn x86_call_displacement_is_masked() {
    let a = [0x55u8, 0x48, 0x89, 0xe5, 0xe8, 0x10, 0x00, 0x00, 0x00];
    let b = [0x55u8, 0x48, 0x89, 0xe5, 0xe8, 0x40, 0x20, 0x00, 0x00];
    assert_eq!(
        signatures::mask_relocatable("x86_64", &a),
        signatures::mask_relocatable("x86_64", &b)
    );
}

#[test]
fn roundtrip_renames_stripped_functions() {
    let mut ctx = ElfContext::open(&fixture("emu_sample.so")).expect("fixture opens");
    let file = signatures::build(&ctx, 20_000).expect("signatures build");
    assert!(
        file.functions.len() >= 3,
        "fixture should expose symbols, got {}",
        file.functions.len()
    );

    let named: Vec<(u64, String)> = file
        .functions
        .iter()
        .filter(|sig| !sig.name.starts_with("sub_"))
        .map(|sig| (sig.address, sig.name.clone()))
        .collect();
    assert!(!named.is_empty(), "expected named functions in the fixture");
    for (addr, _) in &named {
        let stripped = format!("sub_{:x}", addr);
        ctx.rename_function(*addr, &stripped);
    }

    let report = signatures::identify(&mut ctx, &file, true);
    assert!(
        report.matches.len() >= named.len(),
        "expected at least {} matches, got {}",
        named.len(),
        report.matches.len()
    );
    assert_eq!(report.renamed, report.matches.len());
    for (addr, name) in &named {
        let restored = ctx
            .syms_map
            .get(addr)
            .map(|sym| sym.sym.clone())
            .unwrap_or_default();
        assert_eq!(&restored, name, "address {addr:#x} was not renamed back");
    }
}

#[test]
fn ambiguous_prologues_are_not_renamed() {
    // Two reference functions with the same body but different names: the
    // matcher must leave the target alone rather than pick one.
    let mut ctx = ElfContext::open(&fixture("emu_sample.so")).expect("fixture opens");
    let mut file = signatures::build(&ctx, 20_000).expect("signatures build");
    let mut twin = file.functions[0].clone();
    twin.name = "not_the_same_function".to_string();
    file.functions.push(twin);

    let (address, name) = {
        let sig = &file.functions[0];
        (sig.address, sig.name.clone())
    };
    ctx.rename_function(address, &format!("sub_{address:x}"));
    let report = signatures::identify(&mut ctx, &file, true);
    assert!(
        !report.matches.iter().any(|m| m.address == address),
        "{name} was renamed despite an ambiguous signature"
    );
}

#[test]
fn mismatched_architecture_matches_nothing() {
    let mut ctx = ElfContext::open(&fixture("emu_sample.so")).expect("fixture opens");
    let mut file = signatures::build(&ctx, 20_000).expect("signatures build");
    file.arch = "x86_64".to_string();
    let report = signatures::identify(&mut ctx, &file, false);
    assert_eq!(report.matches.len(), 0);
    assert_eq!(report.renamed, 0);
}
