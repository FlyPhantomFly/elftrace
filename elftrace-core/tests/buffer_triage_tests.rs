//! Emulator buffer in/out and constant-return triage, against the committed
//! arm64 fixture.

use elftrace::elf_parser::ElfContext;
use elftrace::emulator::{emulate_function, EmulationOptions};
use elftrace::triage;

fn context() -> ElfContext {
    let path = format!(
        "{}/tests/fixtures/emu_sample.so",
        env!("CARGO_MANIFEST_DIR")
    );
    ElfContext::open(&path).expect("fixture parses as ELF")
}

fn address(ctx: &ElfContext, name: &str) -> u64 {
    ctx.syms_map
        .values()
        .find(|sym| sym.sym == name)
        .map(|sym| sym.value)
        .unwrap_or_else(|| panic!("fixture exports {name}"))
}

#[test]
fn input_buffer_is_passed_and_read_back() {
    let ctx = context();
    let options = EmulationOptions {
        input_buffer: Some(vec![0; 8]),
        output_len: Some(8),
        args: vec![4],
        ..EmulationOptions::default()
    };
    let run =
        emulate_function(&ctx.raw[..], address(&ctx, "emu_fill"), &options).expect("emu_fill runs");
    assert!(run.returned, "stop: {} ({:?})", run.stop_reason, run.fault);
    assert!(run.buffer_address.is_some(), "the buffer was not reported");
    assert_eq!(run.return_value, 4);
    assert_eq!(
        run.output.as_deref(),
        Some(&b"ABCD\0\0\0\0"[..]),
        "emu_fill writes A.. and a terminator into the buffer"
    );
}

#[test]
fn no_buffer_means_no_output() {
    let ctx = context();
    let options = EmulationOptions {
        args: vec![2, 3],
        ..EmulationOptions::default()
    };
    let run =
        emulate_function(&ctx.raw[..], address(&ctx, "emu_add"), &options).expect("emu_add runs");
    assert!(run.buffer_address.is_none());
    assert!(run.output.is_none());
}

#[test]
fn triage_flags_a_constant_and_a_dependent_function() {
    let ctx = context();
    let constant = triage::probe(
        &ctx.raw[..],
        address(&ctx, "emu_hello"),
        4,
        &EmulationOptions::default(),
    )
    .unwrap();
    assert_eq!(constant.returned, 4, "notes: {:?}", constant.notes);
    assert!(constant.constant_return);
    assert!(constant.is_constant(), "{:?}", constant);

    let dependent = triage::probe(
        &ctx.raw[..],
        address(&ctx, "emu_add"),
        4,
        &EmulationOptions::default(),
    )
    .unwrap();
    assert_eq!(dependent.returned, 4, "notes: {:?}", dependent.notes);
    assert!(!dependent.constant_return);
    assert!(!dependent.is_constant());
}
