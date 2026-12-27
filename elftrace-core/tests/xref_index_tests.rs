//! The cross-reference index answers as the scan does (`xref_index`).

mod common;

use elftrace::elf_parser::ElfContext;
use elftrace::xref::find_callers_to;
use elftrace::xref_index;

fn answers(ctx: &ElfContext, targets: &[u64]) -> Vec<String> {
    targets
        .iter()
        .flat_map(|t| find_callers_to(ctx, *t).unwrap())
        .map(|r| {
            format!(
                "{:x}>{:x} {} {} {:?}",
                r.from_address, r.to_address, r.kind, r.instruction, r.caller_func
            )
        })
        .collect()
}

#[test]
fn the_index_finds_what_the_scan_finds_on_every_architecture() {
    for name in [
        "accuracy_aarch64_O2.so",
        "accuracy_armv7a_O2.so",
        "arm32_sample.so",
        "accuracy_x86_64_O2.so",
        "accuracy_i686_O2.so",
        "print_sample.so",
    ] {
        let ctx = ElfContext::open(&common::fixture(name)).unwrap();
        let targets: Vec<u64> = ctx
            .get_info()
            .unwrap()
            .syms
            .iter()
            .filter(|s| s.value != 0)
            .map(|s| s.value)
            .collect();
        let scanned = xref_index::without_index(|| answers(&ctx, &targets));
        assert_eq!(
            xref_index::status(&ctx),
            None,
            "{name}: the scan built nothing"
        );
        let indexed = answers(&ctx, &targets);
        assert!(
            xref_index::status(&ctx).is_some(),
            "{name}: the first question builds it"
        );
        assert_eq!(scanned, indexed, "{name}");
        assert!(!indexed.is_empty(), "{name}: something calls something");
    }
}

#[test]
fn a_patch_builds_a_new_index() {
    let mut ctx = ElfContext::open(&common::fixture("accuracy_aarch64_O0.so")).unwrap();
    let branches = xref_index::prepare(&ctx).unwrap().expect("indexed");
    assert!(branches > 0);
    let callers = find_callers_to(&ctx, 0x68c).unwrap();
    let site = callers
        .first()
        .expect("no_arguments is called")
        .from_address;
    // Turn the call into a nop: the index of the old bytes must not answer.
    ctx.patch_bytes(site, &[0x1f, 0x20, 0x03, 0xd5]).unwrap();
    assert_eq!(xref_index::status(&ctx), None);
    let after = find_callers_to(&ctx, 0x68c).unwrap();
    assert!(after.iter().all(|r| r.from_address != site));
    assert_eq!(after.len() + 1, callers.len());
}
