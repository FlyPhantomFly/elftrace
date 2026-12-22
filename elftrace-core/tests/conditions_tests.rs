//! The in-house decompiler on small functions whose meaning hangs on one flag
//! (`tests/fixtures_src/conditions.c`).

use elftrace::decompiler::{decompile_to_c_in_house, find_function_range, generate_flowchart_text};
use elftrace::elf_parser::ElfContext;

fn open(arch: &str) -> ElfContext {
    ElfContext::open(&format!(
        "{}/tests/fixtures/conditions_{arch}.so",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn address(ctx: &ElfContext, name: &str) -> u64 {
    ctx.syms_map.values().find(|s| s.sym == name).unwrap().value
}

/// `test` sets ZF when the value is zero, so `sete` after it means "is zero".
#[test]
fn a_test_followed_by_equal_means_the_value_is_zero() {
    for arch in ["x86_64", "i686"] {
        let ctx = open(arch);
        for (name, wanted, wrong) in [
            ("is_zero", "== 0) ? 1 : 0", "!= 0) ? 1 : 0"),
            ("is_set", "!= 0) ? 1 : 0", "== 0) ? 1 : 0"),
            ("bit_clear", "& 4) == 0) ? 1 : 0", "!= 0) ? 1 : 0"),
        ] {
            let c = decompile_to_c_in_house(&ctx, address(&ctx, name));
            assert!(c.contains(wanted), "{arch} {name}: {c}");
            assert!(!c.contains(wrong), "{arch} {name}: {c}");
        }
    }
}

#[test]
fn an_arm_call_through_a_register_keeps_its_target() {
    let ctx = open("armv7a");
    let c = decompile_to_c_in_house(&ctx, address(&ctx, "call_pointer"));
    assert!(c.contains("(uintptr_t)r2)("), "{c}");
}

/// `bic` clears bits; it is not a branch and must not end a block.
#[test]
fn a_bit_clear_is_not_a_branch_in_the_flow_chart() {
    let ctx = open("armv7a");
    let chart = generate_flowchart_text(&ctx, address(&ctx, "mask"));
    assert!(chart.contains("bic"), "{chart}");
    assert!(chart.contains("1 block "), "{chart}");
    assert!(chart.contains("[EXIT / RETURN]"), "{chart}");
}

/// Without a symbol size the end is found by reading the code: neither an early
/// return nor a literal load (`ldr r0, [pc, #8]`) ends the function.
#[test]
fn a_function_without_a_size_ends_at_its_last_return() {
    for (file, name) in [
        ("conditions_x86_64.so", "call_pointer"),
        ("conditions_i686.so", "choose"),
        ("conditions_armv7a.so", "choose"),
        ("string_ref_aarch64.so", "use_add"),
    ] {
        let path = format!("{}/tests/fixtures/{file}", env!("CARGO_MANIFEST_DIR"));
        let mut ctx = ElfContext::open(&path).unwrap();
        let at = address(&ctx, name);
        let size = ctx.syms_map[&at].size;
        ctx.syms_map.get_mut(&at).unwrap().size = 0;
        assert_eq!(find_function_range(&ctx, at).size, size, "{file} {name}");
    }
}
