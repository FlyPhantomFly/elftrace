//! Switches as compilers dispatch them on every architecture:
//! `tests/fixtures_src/switches.c` at -O0 and -O2, and two forms of older GCC
//! for ARM. `roundtrip_tests.rs` runs the decompiled C of the same functions.

use elftrace::decompiler::analysis::DecompilerPipeline;
use elftrace::decompiler::arch::ArchKind;
use elftrace::decompiler::ir::{IrExpr, IrFunction, IrStmt};
use elftrace::decompiler::structuring::jumptable::JumpTable;
use elftrace::decompiler::{
    decompile_to_c_in_house, decompile_to_c_structured_in_house, find_function_range,
    generate_flowchart_text,
};
use elftrace::elf_parser::ElfContext;
use elftrace::xref::path_to_offset;

fn open(name: &str) -> ElfContext {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    ElfContext::open(&path).unwrap()
}

fn address(ctx: &ElfContext, name: &str) -> u64 {
    let mut symbols = ctx.syms_map.values();
    symbols.find(|s| s.sym == name).expect(name).value
}

fn lift(ctx: &ElfContext, name: &str) -> IrFunction {
    let range = find_function_range(ctx, address(ctx, name));
    let machine = ctx.get_info().unwrap().e_machine;
    DecompilerPipeline::new(ArchKind::from_e_machine(machine))
        .analyze_function(ctx, range.name, range.start, range.size, range.thumb)
        .unwrap()
}

/// The tables of a function in the order of its code.
fn tables(func: &IrFunction) -> Vec<&JumpTable> {
    let mut tables: Vec<_> = func.jump_tables.values().collect();
    tables.sort_by_key(|t| t.branch);
    tables
}

fn indirect(func: &IrFunction) -> usize {
    let ends = func.blocks.iter().filter_map(|b| b.stmts.last());
    ends.filter(|s| matches!(s, IrStmt::IndirectBranch { .. }))
        .count()
}

/// Every function with the number of cases its switches have at -O2, holes in
/// the range included.
const CASES: &[(&str, &[usize])] = &[
    ("sw_dense", &[7]),
    ("sw_offset", &[10]),
    ("sw_negative", &[6]),
    ("sw_shared", &[8]),
    ("sw_loop", &[10]),
    ("sw_masked", &[8]),
    ("sw_wide", &[30]),
    ("sw_top", &[4]),
    ("sw_half", &[12]),
];

#[test]
fn every_dispatch_is_recovered_on_every_architecture() {
    for arch in ["arm", "thumb", "x86_64", "i686"] {
        for level in ["O0", "O2"] {
            let ctx = open(&format!("switches_{arch}_{level}.so"));
            for (name, cases) in CASES {
                // Comparisons again.
                if *name == "sw_top" && level == "O0" {
                    continue;
                }
                let func = lift(&ctx, name);
                let found: Vec<usize> = tables(&func).iter().map(|t| t.cases.len()).collect();
                // Without optimisation the last value is a bounds check.
                let last = usize::from(*name == "sw_masked" && level == "O0");
                assert_eq!(found[0] + last, cases[0], "{arch} {level} {name}");
                assert_eq!(indirect(&func), found.len(), "{arch} {level} {name}");
            }
            // One after another and one in another.
            let two = lift(&ctx, "sw_two");
            assert_eq!(two.jump_tables.len(), 3, "{arch} {level}");
            assert_eq!(indirect(&two), 3, "{arch} {level}");
            // Six in one: the outer one is found first, and its cases lie
            // between the tables of the others.
            let nested = lift(&ctx, "sw_nested");
            assert_eq!(nested.jump_tables.len(), 7, "{arch} {level}");
            assert_eq!(indirect(&nested), 7, "{arch} {level}");
        }
    }
    // Clang compares on AArch64 unless there are many cases, and packs the
    // distances into halfwords counted in instructions.
    for level in ["O0", "O2"] {
        let func = lift(&open(&format!("switches_aarch64_{level}.so")), "sw_wide");
        assert_eq!(tables(&func)[0].cases.len(), 30, "{level}");
        assert_eq!(indirect(&func), 1);
    }
}

#[test]
fn cases_have_the_values_of_the_source_while_a_register_has_them() {
    // `a` itself is still in its register.
    let func = lift(&open("switches_arm_O2.so"), "sw_offset");
    let table = tables(&func)[0].clone();
    let first = table.cases.first().unwrap().0;
    assert!(first == 100 || first == 0, "{table:?}");
    // Holes go where the default goes.
    let default = table.default_target.unwrap();
    for hole in [2, 6, 7] {
        assert_eq!(table.cases[hole].1, default, "{table:?}");
    }
    // The table ends the life of the register in this loop, but the read of the
    // table is not needed for a `switch`.
    let func = lift(&open("switches_arm_O2.so"), "sw_loop");
    let table = tables(&func)[0];
    assert!(matches!(table.selector, IrExpr::Reg(..)), "{table:?}");
    let block = func
        .blocks
        .iter()
        .find(|b| b.start_address == table.block_start);
    assert_eq!(block.unwrap().stmts.len(), 1, "{block:?}");
}

#[test]
fn the_selector_may_come_from_another_table() {
    // On AArch64 Clang compares instead.
    for arch in ["arm", "thumb", "x86_64", "i686"] {
        for level in ["O0", "O2"] {
            let func = lift(&open(&format!("switches_{arch}_{level}.so")), "read_kind");
            let found: Vec<usize> = tables(&func).iter().map(|t| t.cases.len()).collect();
            assert_eq!(found, [11], "{arch} {level}");
        }
    }
}

#[test]
fn a_local_keeps_its_name_after_a_tail_jump() {
    for level in ["O0", "O2"] {
        let ctx = open(&format!("switches_i686_{level}.so"));
        let c = decompile_to_c_in_house(&ctx, address(&ctx, "tail_frame"));
        assert!(!c.contains("ebp"), "{c}");
    }
}

#[test]
fn a_table_in_the_code_is_not_code() {
    for (arch, entry) in [("arm", 4), ("thumb", 1)] {
        let ctx = open(&format!("switches_{arch}_O2.so"));
        let func = lift(&ctx, "sw_dense");
        let table = tables(&func)[0];
        let data = table.inline_data.clone().unwrap();
        assert_eq!(data.end - data.start, 7 * entry, "{arch}");
        assert!(func.blocks.iter().all(|b| !data.contains(&b.start_address)));
        let flow = generate_flowchart_text(&ctx, func.start_address);
        assert!(
            !flow.contains(&format!("  0x{:08x}:", data.start)),
            "{arch}:\n{flow}"
        );
        // The listings neither read the table nor print its bytes as code.
        for text in [
            decompile_to_c_in_house(&ctx, func.start_address),
            decompile_to_c_structured_in_house(&ctx, func.start_address),
        ] {
            assert!(!text.contains("__asm__"), "{arch}:\n{text}");
            assert!(!text.contains(&format!("{:x}", data.start)), "{text}");
        }
    }
}

#[test]
fn the_flowchart_and_the_path_follow_the_cases() {
    for arch in ["arm", "thumb", "x86_64", "i686"] {
        let ctx = open(&format!("switches_{arch}_O2.so"));
        let func = lift(&ctx, "sw_dense");
        let table = tables(&func)[0];
        let flow = generate_flowchart_text(&ctx, func.start_address);
        assert!(flow.contains("[SWITCH] 7 cases on "), "{arch}:\n{flow}");
        assert!(flow.contains("[DEFAULT]"), "{arch}:\n{flow}");
        let (_, target) = table.cases[3];
        assert!(
            flow.contains("case 3 -> Block ") && flow.contains(&format!("(0x{target:08x})")),
            "{arch}:\n{flow}"
        );
        let path = path_to_offset(&ctx, target);
        assert_eq!(path.error, None, "{arch}");
        assert!(
            path.decision_points.iter().any(|d| d.edge == "case 3"),
            "{arch}: {:?}",
            path.decision_points
        );
    }
}

#[test]
fn the_conditional_dispatches_of_older_gcc_are_switches() {
    let ctx = open("switches_gcc_arm.elf");
    let func = lift(&ctx, "gcc_addresses");
    let table = tables(&func)[0];
    let start = func.start_address;
    let cases: Vec<_> = table.cases.iter().map(|(v, t)| (*v, t - start)).collect();
    assert_eq!(cases, [(0, 28), (1, 36), (2, 44), (3, 36)]);
    let text = decompile_to_c_structured_in_house(&ctx, start);
    assert!(text.contains("switch (a0)"), "{text}");
    assert!(!text.contains("__asm__"), "{text}");
    let flow = generate_flowchart_text(&ctx, start);
    assert!(flow.contains("[SWITCH] 4 cases on r0"), "{flow}");

    let func = lift(&ctx, "gcc_branches");
    let table = tables(&func)[0];
    let start = func.start_address;
    let cases: Vec<_> = table.cases.iter().map(|(v, t)| (*v, t - start)).collect();
    assert_eq!(cases, [(0, 16), (1, 20), (2, 24)]);
    assert_eq!(table.inline_data, None);
}

#[test]
fn a_jump_nothing_bounds_is_not_a_switch() {
    let ctx = open("switches_gcc_arm.elf");
    let func = lift(&ctx, "unbounded");
    assert_eq!(indirect(&func), 1);
    assert!(func.jump_tables.is_empty(), "{:?}", func.jump_tables);
    let text = decompile_to_c_structured_in_house(&ctx, func.start_address);
    assert!(!text.contains("switch ("), "{text}");
    assert!(text.contains("indirect branch ->"), "{text}");
}

#[test]
fn a_table_with_one_bad_entry_is_refused() {
    // Case 3 of the i386 table leads out of the function.
    let mut ctx = open("switches_i686_O2.so");
    let func = lift(&ctx, "sw_dense");
    let targets: Vec<u32> = {
        let table = tables(&func)[0];
        table.cases.iter().map(|(_, t)| *t as u32).collect()
    };
    // Entries are distances from one base: find seven words that differ as the
    // targets do.
    let word = |at: usize| u32::from_le_bytes(ctx.raw[at..at + 4].try_into().unwrap());
    let place = (0..ctx.raw.len() - 28)
        .step_by(4)
        .find(|at| {
            (1..7).all(|i| {
                word(at + 4 * i).wrapping_sub(word(*at)) == targets[i].wrapping_sub(targets[0])
            })
        })
        .expect("the table");
    let bad = word(place + 12).wrapping_add(0x1000).to_le_bytes();
    let at = ctx.offset_to_vaddr(place as u64 + 12).unwrap();
    ctx.patch_bytes(at, &bad).unwrap();
    assert!(lift(&ctx, "sw_dense").jump_tables.is_empty());
}

#[test]
fn an_address_in_the_first_page_is_complete() {
    // `adrp x8, 0; add x8, x8, #0x4b4`: a small library has its constants there.
    use elftrace::decompiler::lifters::{arm64::Arm64Lifter, InstructionLifter};
    let ctx = ElfContext::stub();
    let mut lifter = Arm64Lifter::new();
    lifter.lift(&ctx, 0x1000, "adrp", "x8, 0", &[0; 4]);
    let stmts = lifter.lift(&ctx, 0x1004, "add", "x8, x8, #0x4b4", &[0; 4]);
    let [IrStmt::Assign { src, .. }] = stmts.as_slice() else {
        panic!("{stmts:?}");
    };
    assert_eq!(*src, IrExpr::Const(0x4b4));
}

#[test]
fn a_negative_number_is_not_a_register() {
    use elftrace::decompiler::lifters::{x86_32::X86_32Lifter, InstructionLifter};
    let ctx = ElfContext::stub();
    let stmts = X86_32Lifter::new().lift(&ctx, 0x1000, "add", "edx, -0x69", &[0; 3]);
    let text = format!("{stmts:?}");
    assert!(
        text.contains(&format!("Const({})", 0xffff_ff97u32)),
        "{text}"
    );
}

#[test]
fn a_constant_kept_in_arm_code_is_printed_as_the_number() {
    let ctx = open("switches_arm_O0.so");
    for decompile in [decompile_to_c_in_house, decompile_to_c_structured_in_house] {
        let c = decompile(&ctx, address(&ctx, "sw_nested"));
        assert!(c.contains(&format!("{:#x}", 70001)), "{c}");
    }
}
