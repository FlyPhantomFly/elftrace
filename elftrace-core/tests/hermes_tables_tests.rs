//! Every bytecode version hermes-decomp has a table for, on a generated bundle,
//! the numbers of the two versions current React Native uses, and those of the
//! one Hermes is developing.

use elftrace::hermes::HermesBundle;
use hbc_decomp::opcode::available_versions;
use hbc_decomp::write::create::{create_minimal, CreateOptions};
use hbc_decomp::BytecodeFormat;

fn bundle(version: u32, body: &[u8]) -> Result<HermesBundle, String> {
    let bytes = create_minimal(&CreateOptions {
        version,
        global_body: body.to_vec(),
        strings: vec!["global".to_string(), "hello".to_string()],
    })
    .expect("a minimal bundle");
    HermesBundle::open(bytes, "minimal.hbc")
}

#[test]
fn every_version_opens_disassembles_and_decompiles() {
    let versions = available_versions();
    assert_eq!(versions.last(), Some(&100));
    for &version in versions {
        let bundle = bundle(version, &[]).unwrap_or_else(|e| panic!("v{version}: {e}"));
        assert_eq!(bundle.summary().version, version);
        let disasm = bundle
            .disasm(0)
            .unwrap_or_else(|e| panic!("v{version}: {e}"));
        let names: Vec<&str> = disasm.rows.iter().map(|r| r.mnemonic.as_str()).collect();
        assert_eq!(names, ["LoadConstUndefined", "Ret"], "v{version}");
        let code = bundle.decompile(0);
        code.unwrap_or_else(|e| panic!("v{version}: {e}"));
    }
}

#[test]
fn a_newer_version_is_refused_by_number() {
    let error = bundle(101, &[]).err().expect("v101 has no table");
    assert!(error.contains("v101") && error.contains("v100"), "{error}");
}

/// The released v99 compiler has no number-only greater-than jumps. A table with
/// them moves every later opcode, and `===` reads as `>=`.
#[test]
fn v98_and_v99_number_opcodes_like_the_released_compilers() {
    for (version, count, strict_equal, spawn_async) in [(98, 219, 211, 57), (99, 220, 212, 58)] {
        let format = BytecodeFormat::for_version(version).unwrap();
        assert_eq!(format.definitions.len(), count, "v{version}");
        let opcode = |name: &str| {
            let found = format.definitions.iter().find(|d| d.name == name);
            found
                .unwrap_or_else(|| panic!("v{version} lacks {name}"))
                .opcode
        };
        let undefined = opcode("LoadConstUndefined");
        let ret = opcode("Ret");
        let body = [undefined, 0, strict_equal, 4, 0, 0, ret, 0];
        let bundle = bundle(version, &body).unwrap();
        let rows = bundle.disasm(0).unwrap().rows;
        assert_eq!(rows[1].mnemonic, "JStrictEqual", "v{version}: {rows:?}");
        let builtins = hbc_decomp::opcode::builtins_for_version(version);
        assert_eq!(builtins[spawn_async], "HermesBuiltin.spawnAsync");
        assert_eq!(builtins[2], "Array.isArray");
    }
}

/// No released compiler builds v100. The table is that of static_h
/// 64d47e223980; later builds differ under the same number.
#[test]
fn v100_tables_are_those_of_the_build_they_were_made_from() {
    let format = BytecodeFormat::for_version(100).unwrap();
    assert_eq!(format.definitions.len(), 221);
    let definition = |name: &str| {
        let found = format.definitions.iter().find(|d| d.name == name);
        found.unwrap_or_else(|| panic!("v100 lacks {name}"))
    };
    assert_eq!(definition("Imul").opcode, 45);
    for (name, operands) in [
        ("NewObjectWithParent", 3),
        ("NewFastArray", 3),
        ("CreateThisForNew", 4),
        ("CreateThisForSuper", 5),
        ("IteratorClose", 2),
    ] {
        assert_eq!(definition(name).operand_types.len(), operands, "{name}");
    }
    let builtins = hbc_decomp::opcode::builtins_for_version(100);
    assert_eq!(builtins.len(), 85);
    assert_eq!(builtins[82], "HermesBuiltin.spawnAsync");
}
