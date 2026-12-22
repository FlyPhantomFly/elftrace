//! Emulation against a committed arm64-v8a fixture (`tests/fixtures/emu_sample.so`,
//! rebuilt by `tests/fixtures_src/build.sh`). These are real executions in
//! Unicorn, so they check the loader, the import stubs and the report together.

use elftrace::elf_parser::ElfContext;
use elftrace::emulator::{
    emulate_function, EmulationOptions, JavaEnv, SetupCall, MAX_INSTRUCTIONS_LIMIT,
};

fn fixture_path() -> String {
    format!(
        "{}/tests/fixtures/emu_sample.so",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn fixture_bytes() -> Vec<u8> {
    std::fs::read(fixture_path()).expect("fixture emu_sample.so is committed")
}

fn fixture_context() -> ElfContext {
    ElfContext::open(&fixture_path()).expect("fixture parses as ELF")
}

fn function_address(ctx: &ElfContext, name: &str) -> u64 {
    ctx.syms_map
        .values()
        .find(|sym| sym.sym == name)
        .map(|sym| sym.value)
        .unwrap_or_else(|| panic!("fixture exports {name}"))
}

fn run(name: &str, opts: EmulationOptions) -> elftrace::emulator::Emulation {
    let ctx = fixture_context();
    let address = function_address(&ctx, name);
    emulate_function(&ctx.raw[..], address, &opts).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn args(values: &[u64]) -> EmulationOptions {
    EmulationOptions {
        args: values.to_vec(),
        ..EmulationOptions::default()
    }
}

#[test]
fn returns_the_arithmetic_result_in_x0() {
    let run = run("emu_add", args(&[2, 3]));
    assert!(run.returned, "stop: {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(run.stop_reason, "returned");
    assert_eq!(run.return_value, 5);
    assert!(run.imports_called.is_empty());
}

#[test]
fn reports_the_string_x0_points_at() {
    let run = run("emu_hello", EmulationOptions::default());
    assert!(run.returned);
    assert_eq!(run.return_string.as_deref(), Some("hello from emu"));
    assert_eq!(
        run.summary(),
        format!("{} (x0 -> \"hello from emu\")", run.return_value)
    );
}

#[test]
fn names_the_import_an_indirect_call_reaches() {
    // An unmodelled import answers failure (x0 = 0) instead of leaving its
    // argument in place, so the caller adds 7 to 0.
    let run = run("emu_call_import", args(&[1, 2]));
    assert!(run.returned, "stop: {}", run.stop_reason);
    assert_eq!(run.return_value, 7);
    assert_eq!(run.imports_called, vec![("emu_import_add".to_string(), 1)]);
    assert_eq!(run.stub_imports, 2);
    assert!(
        run.stub_notes
            .iter()
            .any(|note| note.contains("emu_import_add") && note.contains("returns 0")),
        "{:?}",
        run.stub_notes
    );
}

#[test]
fn passes_a_stack_string_in_x0() {
    let options = EmulationOptions {
        stack_string: Some("Z".to_string()),
        ..EmulationOptions::default()
    };
    let run = run("emu_first_char", options);
    assert!(run.returned);
    assert_eq!(run.return_value, 'Z' as u64);
}

#[test]
fn records_written_strings_and_ranges() {
    let options = EmulationOptions {
        stack_string: Some("XXXXXXXXXX".to_string()),
        args: vec![10],
        ..EmulationOptions::default()
    };
    let run = run("emu_fill", options);
    assert!(run.returned);
    assert!(run.write_bytes >= 11, "wrote {} bytes", run.write_bytes);
    assert!(!run.writes.is_empty());
    assert!(
        run.strings.iter().any(|s| s == "ABCDEFGHIJ"),
        "strings: {:?}",
        run.strings
    );
}

#[test]
fn reads_back_any_guest_address_not_just_the_input_buffer() {
    // The function writes into its own .bss block; the address a caller has is
    // the image-relative one from the symbol table, so this also checks the
    // fallback from absolute to image-relative.
    let ctx = fixture_context();
    let scratch = function_address(&ctx, "emu_scratch");
    let address = function_address(&ctx, "emu_fill_scratch");
    let options = EmulationOptions {
        output_from: Some((scratch, 6)),
        ..EmulationOptions::default()
    };
    let run = emulate_function(&ctx.raw[..], address, &options).expect("run emu_fill_scratch");
    assert!(run.returned, "stop: {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(run.output.as_deref(), Some(&b"ABCDE\0"[..]));
    assert_eq!(run.output_address, Some(run.return_value));

    // The same run pointed at the absolute address the function returned works
    // without the fallback, and an unmapped address reports no bytes instead of
    // inventing them.
    let absolute = EmulationOptions {
        output_from: Some((run.return_value, 6)),
        ..EmulationOptions::default()
    };
    let again = emulate_function(&ctx.raw[..], address, &absolute).expect("run again");
    assert_eq!(again.output.as_deref(), Some(&b"ABCDE\0"[..]));
    assert_eq!(again.output_address, Some(run.return_value));

    let unmapped = EmulationOptions {
        output_from: Some((0xdead_0000, 6)),
        ..EmulationOptions::default()
    };
    let empty =
        emulate_function(&ctx.raw[..], address, &unmapped).expect("run on an unmapped address");
    assert!(empty.returned);
    assert_eq!(empty.output, None);
}

#[test]
fn trace_lists_branch_and_call_targets_and_collapses_loops() {
    // emu_fill runs its body ten times: the loop must collapse into rows with a
    // count, not one row per pass, or ten iterations would eat the whole cap.
    let options = EmulationOptions {
        stack_string: Some("XXXXXXXXXX".to_string()),
        args: vec![10],
        ..EmulationOptions::default()
    };
    let filled = run("emu_fill", options);
    assert!(filled.returned, "stop: {}", filled.stop_reason);
    assert!(!filled.trace.is_empty());
    assert!(filled.trace.len() <= 200);
    let entry = &filled.trace[0];
    assert_eq!(entry.address, filled.function);
    assert_eq!(entry.kind, "block");
    assert!(entry.symbol.is_some(), "entry row has no symbol: {entry:?}");
    assert!(
        filled.trace.iter().any(|step| step.count > 1),
        "no loop row: {:?}",
        filled.trace
    );
    assert_eq!(filled.trace_dropped, 0);

    // A call into an import is its own row, attributed to a real block so the
    // UI can jump to the caller.
    let called = run("emu_call_import", args(&[1, 2]));
    let call = called
        .trace
        .iter()
        .find(|step| step.kind == "call")
        .unwrap_or_else(|| panic!("no call row: {:?}", called.trace));
    assert_eq!(call.symbol.as_deref(), Some("emu_import_add"));
    assert_eq!(call.count, 1);
    assert!(
        called
            .trace
            .iter()
            .any(|step| step.kind == "block" && step.address == call.address),
        "call row points at no block: {call:?}"
    );
}

#[test]
fn stops_at_the_instruction_budget() {
    let options = EmulationOptions {
        max_instructions: 1,
        ..EmulationOptions::default()
    };
    let run = run("emu_hello", options);
    assert!(!run.returned);
    assert_eq!(run.stop_reason, "instruction_limit");
}

#[test]
fn rejects_a_non_executable_address_with_the_executable_ranges() {
    let ctx = fixture_context();
    let error = emulate_function(&ctx.raw[..], 0, &EmulationOptions::default())
        .expect_err("0x0 is not in .text");
    assert!(
        error.contains("not inside an executable segment"),
        "{error}"
    );
    assert!(error.contains("executable ranges"), "{error}");
}

#[test]
fn rejects_an_unsupported_architecture() {
    // A header-only ELF64 declaring RISC-V: parses, but is no guest we run.
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // little-endian
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    let error = emulate_function(&elf, 0x1000, &EmulationOptions::default())
        .expect_err("RISC-V is not an emulated guest");
    assert!(error.contains("code only"), "{error}");
}

#[test]
fn enforces_the_instruction_and_argument_limits() {
    let ctx = fixture_context();
    let address = function_address(&ctx, "emu_add");
    let too_many = EmulationOptions {
        max_instructions: MAX_INSTRUCTIONS_LIMIT + 1,
        ..EmulationOptions::default()
    };
    assert!(emulate_function(&ctx.raw[..], address, &too_many).is_err());
    let too_many_args = EmulationOptions {
        args: vec![0; 13],
        ..EmulationOptions::default()
    };
    assert!(emulate_function(&ctx.raw[..], address, &too_many_args).is_err());
    let zero_budget = EmulationOptions {
        timeout_ms: 0,
        ..EmulationOptions::default()
    };
    assert!(emulate_function(&ctx.raw[..], address, &zero_budget).is_err());
}

#[test]
fn synthetic_this_runs_past_the_first_field_read_and_says_so() {
    let ctx = fixture_context();
    let address = function_address(&ctx, "emu_first_char");
    let plain = emulate_function(&ctx.raw[..], address, &EmulationOptions::default())
        .expect("emu_first_char() with no arguments");
    assert!(!plain.returned, "a null pointer must fault");
    let opts = EmulationOptions {
        synthetic_this: true,
        ..EmulationOptions::default()
    };
    let run = emulate_function(&ctx.raw[..], address, &opts).expect("synthetic emu_first_char()");
    assert!(run.returned, "stop {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(run.return_value, 0, "a zeroed object reads as 0");
    assert!(
        run.stub_notes
            .first()
            .map(|n| n.contains("synthetic"))
            .unwrap_or(false),
        "the report must mark the object as synthetic: {:?}",
        run.stub_notes
    );
}

#[test]
fn fixture_bytes_stay_in_sync_with_the_context() {
    // The report's addresses are image-relative, i.e. exactly the symbol values.
    let ctx = fixture_context();
    let address = function_address(&ctx, "emu_add");
    let run = emulate_function(&ctx.raw[..], address, &args(&[0, 0])).expect("emu_add(0,0)");
    assert_eq!(run.function, address);
    assert_eq!(&fixture_bytes()[..], &ctx.raw[..]);
}

// ARM32 (armv7) fixture: tests/fixtures/arm32_sample.so

fn arm32_context() -> ElfContext {
    let path = format!(
        "{}/tests/fixtures/arm32_sample.so",
        env!("CARGO_MANIFEST_DIR")
    );
    ElfContext::open(&path).expect("arm32 fixture parses as ELF")
}

fn arm32_run(name: &str, opts: EmulationOptions) -> elftrace::emulator::Emulation {
    let ctx = arm32_context();
    let address = function_address(&ctx, name);
    emulate_function(&ctx.raw[..], address, &opts).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn emulates_arm32_thumb_code_reached_through_an_odd_pointer() {
    let ctx = arm32_context();
    // `syms_map` masks the Thumb bit, so the address arrives even; emulation
    // must recover the instruction set from the raw symbol table.
    let address = function_address(&ctx, "thumb_entry");
    assert_eq!(address & 1, 0, "the context masks st_value's Thumb bit");
    // thumb_entry(3) sums (i*5-2) + (i*3+1) for i in 0..3, mixing a Thumb
    // helper with an ARM function reached through blx.
    let run = arm32_run("thumb_entry", args(&[3]));
    assert!(run.returned, "stop: {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(run.stop_reason, "returned");
    assert_eq!(run.return_value, 21);
    assert!(
        run.imports_called.is_empty(),
        "arm_entry is defined in the image, so blx executes real code, not a stub"
    );
    assert_eq!(run.arg_registers.len(), 4, "AAPCS32 exposes r0-r3");
}

#[test]
fn a_thumb_function_calls_an_import_through_the_plt() {
    // The GOT word holds a Thumb stub's address. If its low bit is clear, the
    // ARM PLT loads the even address, runs the stub's Thumb `bx lr` as ARM and
    // slides through the zero padding until it leaves the stub table.
    let run = arm32_run("thumb_import_probe", args(&['a' as u64]));
    assert!(run.returned, "stop: {} ({:?})", run.stop_reason, run.fault);
    assert_ne!(run.stop_reason, "bad_branch");
    assert_eq!(run.return_value, 3, "strlen(\"axy\")");
    assert!(
        run.imports_called
            .iter()
            .any(|(name, _)| name.contains("strlen")),
        "strlen is served from its stub: {:?}",
        run.imports_called
    );
}

#[test]
fn emulates_arm32_arm_code_at_an_even_address() {
    let ctx = arm32_context();
    let address = function_address(&ctx, "arm_entry");
    assert_eq!(address & 1, 0, "arm_entry's st_value is even (ARM mode)");
    let run = arm32_run("arm_entry", args(&[4]));
    assert!(run.returned, "stop: {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(run.return_value, 13);
}

#[test]
fn arm32_passes_arguments_past_r3_on_the_stack() {
    let ctx = arm32_context();
    let address = function_address(&ctx, "arm_entry");
    // AAPCS32 keeps four in r0-r3 and puts the fifth at [sp], so a fifth
    // argument is carried rather than refused.
    let run = emulate_function(&ctx.raw[..], address, &args(&[4, 0, 0, 0, 9]))
        .expect("AAPCS32 takes four register arguments and the rest on the stack");
    assert!(run.returned, "stop: {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(run.return_value, 13, "the register argument is what counts");
}

// x86-64 and i386 fixtures: tests/fixtures/x86_sample{,32}.so

fn x86_run(fixture: &str, name: &str, opts: EmulationOptions) -> elftrace::emulator::Emulation {
    let path = format!("{}/tests/fixtures/{}", env!("CARGO_MANIFEST_DIR"), fixture);
    let ctx = ElfContext::open(&path).expect("x86 fixture parses as ELF");
    let address = function_address(&ctx, name);
    emulate_function(&ctx.raw[..], address, &opts).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn emulates_an_x86_64_function_through_the_sysv_abi() {
    // compute(x, y) = x*3 + 1 + y, with the helper called through the PLT.
    let run = x86_run("x86_sample.so", "compute", args(&[3, 10]));
    assert!(run.returned, "stop: {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(run.return_value, 20);
    assert_eq!(run.arg_registers.first(), Some(&20));
}

#[test]
fn emulates_an_i386_function_through_the_cdecl_abi() {
    let run = x86_run("x86_sample32.so", "compute", args(&[3, 10]));
    assert!(run.returned, "stop: {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(run.return_value, 20);
    assert_eq!(run.arg_registers.first(), Some(&20));
}

#[test]
fn emulates_thumb_code_only_the_call_walk_knows() {
    // `thumb_local` is hidden and stripped from `.symtab`; only `thumb_entry`
    // survives in `.dynsym`, so the stripped image has no symbol at 0x378.
    // The bl-walk the decompiler uses must still mark it Thumb.
    let sample = arm32_context();
    let address = function_address(&sample, "thumb_local");
    assert_eq!(address & 1, 0, "the context masks st_value's Thumb bit");
    let path = format!(
        "{}/tests/fixtures/arm32_stripped.so",
        env!("CARGO_MANIFEST_DIR")
    );
    let stripped = ElfContext::open(&path).expect("stripped fixture parses as ELF");
    let run = emulate_function(&stripped.raw[..], address, &args(&[3]))
        .unwrap_or_else(|e| panic!("thumb_local: {e}"));
    assert!(run.returned, "stop: {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(run.return_value, 13);
}

fn tiny_elf64(machine: u16, entry: u64, vaddr: u64, code: &[u8]) -> Vec<u8> {
    let mut elf = vec![0u8; 64 + 56];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&machine.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&entry.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    let ph = 64;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // R|X
    elf[ph + 8..ph + 16].copy_from_slice(&120u64.to_le_bytes()); // p_offset
    elf[ph + 16..ph + 24].copy_from_slice(&vaddr.to_le_bytes());
    elf[ph + 24..ph + 32].copy_from_slice(&vaddr.to_le_bytes());
    elf[ph + 32..ph + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());
    elf[ph + 40..ph + 48].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    elf.extend_from_slice(code);
    elf
}

#[test]
fn a_null_dereference_reports_read_and_hints_at_the_missing_argument() {
    // `mov rax, [rdi]; ret` with no arguments: rdi (this) is 0.
    let elf = tiny_elf64(62, 0x400000, 0x400000, &[0x48, 0x8b, 0x07, 0xc3]);
    let run = emulate_function(&elf, 0x400000, &EmulationOptions::default())
        .expect("a hand-built x86-64 ELF runs");
    let fault = run.fault.as_ref().expect("the load faults");
    assert_eq!(fault.access, "read", "Unicorn reports READ_UNMAPPED");
    assert_eq!(fault.address, 0);
    let hint = run
        .null_argument_hint(false)
        .expect("no arguments plus a null fault is explained");
    assert!(hint.contains("this/self"), "{hint}");
    assert!(
        run.null_argument_hint(true).is_none(),
        "with arguments the fault is the caller's data, not a missing this"
    );
}

#[test]
fn a_null_dereference_names_the_argument_register_for_the_architecture() {
    // x86-64: `mov rax, [rdi]; ret` — rdi is the first argument.
    let x86 = tiny_elf64(62, 0x400000, 0x400000, &[0x48, 0x8b, 0x07, 0xc3]);
    let run = emulate_function(&x86, 0x400000, &EmulationOptions::default())
        .expect("a hand-built x86-64 ELF runs");
    let hint = run
        .null_argument_hint(false)
        .expect("no arguments plus a null fault is explained");
    assert!(hint.contains("rdi"), "x86-64 this/self register: {hint}");
    assert!(
        !hint.contains("JavaVM"),
        "a JNI_OnLoad entry is handed a table, so the hint must not blame a missing VM: {hint}"
    );

    // AArch64: `ldr x0, [x0]; ret` — x0 is the first argument.
    let arm = tiny_elf64(
        183,
        0x400000,
        0x400000,
        &[0x00, 0x00, 0x40, 0xf9, 0xc0, 0x03, 0x5f, 0xd6],
    );
    let run = emulate_function(&arm, 0x400000, &EmulationOptions::default())
        .expect("a hand-built AArch64 ELF runs");
    let hint = run
        .null_argument_hint(false)
        .expect("no arguments plus a null fault is explained");
    assert!(hint.contains("x0"), "AArch64 this/self register: {hint}");
    assert!(
        !hint.contains("x1"),
        "x1 is JNI_OnLoad's reserved argument, not the JavaVM: {hint}"
    );
}

fn heap_path(file: &str) -> String {
    format!("{}/tests/fixtures/{file}", env!("CARGO_MANIFEST_DIR"))
}

/// Run an export of one of the heap fixtures (arm64 or x86-64) by name.
fn heap_run(file: &str, name: &str, opts: EmulationOptions) -> elftrace::emulator::Emulation {
    let ctx = ElfContext::open(&heap_path(file)).expect("heap fixture parses as ELF");
    let address = function_address(&ctx, name);
    emulate_function(&ctx.raw[..], address, &opts).unwrap_or_else(|e| panic!("{file} {name}: {e}"))
}

#[test]
fn a_malloc_import_returns_writable_memory() {
    for file in ["heap_sample.so", "heap_sample_x64.so"] {
        let run = heap_run(file, "emu_alloc_write", args(&[4]));
        assert!(
            run.returned,
            "{file}: stop {} ({:?})",
            run.stop_reason, run.fault
        );
        assert_eq!(run.return_value, 16, "{file}: 7 + 9 from the block");
        assert!(
            run.imports_called.iter().any(|(name, _)| name == "malloc"),
            "{file}: {:?}",
            run.imports_called
        );
    }
}

#[test]
fn an_allocation_larger_than_the_heap_returns_null() {
    for file in ["heap_sample.so", "heap_sample_x64.so"] {
        let run = heap_run(file, "emu_alloc_too_big", EmulationOptions::default());
        assert!(run.returned, "{file}: stop {}", run.stop_reason);
        assert_eq!(run.return_value, 0, "{file}: malloc(1 GiB) must fail");
    }
}

#[test]
fn calloc_is_zeroed_and_realloc_keeps_the_first_byte() {
    for file in ["heap_sample.so", "heap_sample_x64.so"] {
        let zero = heap_run(file, "emu_calloc_zero", args(&[8]));
        assert!(zero.returned, "{file}: stop {}", zero.stop_reason);
        assert_eq!(zero.return_value, 0, "{file}: calloc memory is zeroed");

        let kept = heap_run(file, "emu_realloc_keeps", args(&[4]));
        assert!(kept.returned, "{file}: stop {}", kept.stop_reason);
        assert_eq!(kept.return_value, 5, "{file}: realloc kept the byte");
    }
}

#[test]
fn memory_and_string_imports_do_the_work_in_guest_memory() {
    let cases: [(&str, u64); 6] = [
        ("emu_memcpy_roundtrip", 9),
        ("emu_memset_fill", 6),
        ("emu_strlen_of_text", 7),
        ("emu_memchr_finds", 4),
        ("emu_strncpy_pad", 209),
        ("emu_strcmp_order", (-1i64) as u64),
    ];
    for file in ["heap_sample.so", "heap_sample_x64.so"] {
        for (name, want) in cases {
            let run = heap_run(file, name, EmulationOptions::default());
            assert!(
                run.returned,
                "{file} {name}: stop {} ({:?})",
                run.stop_reason, run.fault
            );
            assert_eq!(run.return_value, want, "{file} {name}");
            assert!(
                run.stub_notes.is_empty(),
                "{file} {name}: {:?}",
                run.stub_notes
            );
        }
    }
}

#[test]
fn construct_this_runs_the_class_constructor_and_passes_the_object() {
    const METHOD: &str = "_ZN8EmuThing5valueEv";
    for file in ["heap_sample.so", "heap_sample_x64.so"] {
        // Without the option nothing is invented: the method sees a null this.
        let plain = heap_run(file, METHOD, EmulationOptions::default());
        assert!(plain.returned, "{file}: stop {}", plain.stop_reason);
        // `int` return: the register holds 0xFFFFFFFF, not a sign-extended -1.
        assert_eq!(plain.return_value as u32, u32::MAX, "{file}: no receiver");
        assert!(plain.constructed.is_none(), "{file}");

        let opts = EmulationOptions {
            construct_this: true,
            ..EmulationOptions::default()
        };
        let run = heap_run(file, METHOD, opts);
        let object = run
            .constructed
            .unwrap_or_else(|| panic!("{file}: no object ({:?})", run.construct_note));
        assert_ne!(object, 0, "{file}: the receiver is real heap memory");
        assert!(
            run.returned,
            "{file}: stop {} ({:?})",
            run.stop_reason, run.fault
        );
        // The constructor stored 40 and malloc'd a 2, both through emulated code.
        assert_eq!(run.return_value, 42, "{file}: {:?}", run.stub_notes);
        assert!(
            run.construct_note.is_none(),
            "{file}: {:?}",
            run.construct_note
        );

        // Arguments win: the caller's own receiver is used, and said so.
        let given = heap_run(
            file,
            METHOD,
            EmulationOptions {
                construct_this: true,
                args: vec![0],
                ..EmulationOptions::default()
            },
        );
        assert_eq!(
            given.return_value as u32,
            u32::MAX,
            "{file}: this = 0 as given"
        );
        assert!(given.constructed.is_none(), "{file}");
        assert!(
            given
                .construct_note
                .as_deref()
                .unwrap_or("")
                .contains("ignored"),
            "{file}: {:?}",
            given.construct_note
        );

        // A C function has no class to construct: say so instead of guessing.
        let plain_c = heap_run(
            file,
            "emu_alloc_write",
            EmulationOptions {
                construct_this: true,
                args: vec![4],
                ..EmulationOptions::default()
            },
        );
        assert!(plain_c.constructed.is_none(), "{file}");
    }
}

/// A read through the thread pointer, the way a stack protector's prologue
/// reaches its canary. The emulator maps a zeroed thread-local block, so the
/// load must land instead of faulting at an unmapped address.
#[test]
fn a_thread_pointer_read_lands_in_the_mapped_block() {
    for file in ["tls_sample.so", "tls_sample_x64.so", "tls_sample_arm32.so"] {
        let ctx = ElfContext::open(&heap_path(file)).expect("tls fixture parses as ELF");
        let address = function_address(&ctx, "emu_tls_canary");
        let run = emulate_function(&ctx.raw[..], address, &EmulationOptions::default())
            .unwrap_or_else(|e| panic!("{file}: {e}"));
        assert!(
            run.returned,
            "{file}: stop {} ({:?})",
            run.stop_reason, run.fault
        );
        assert_eq!(run.return_value, 0, "{file}: the mapped block is zeroed");
    }
    // i386 keeps a zero GS base (Unicorn's 32-bit GS_BASE write is a no-op), so
    // the read faults at the canary's offset and the report must say why.
    let ctx = ElfContext::open(&heap_path("tls_sample_i386.so")).expect("i386 fixture parses");
    let address = function_address(&ctx, "emu_tls_canary");
    let run = emulate_function(&ctx.raw[..], address, &EmulationOptions::default())
        .expect("i386 tls fixture emulates");
    assert!(!run.returned, "i386 has no settable thread pointer");
    assert_eq!(
        run.fault.as_ref().map(|f| f.address),
        Some(0x28),
        "i386 faults at the %gs canary offset: {:?}",
        run.fault
    );
    assert!(
        run.stub_notes.iter().any(|n| n.contains("thread pointer")),
        "the report names the missing thread pointer: {:?}",
        run.stub_notes
    );
}

/// The printf family formats over guest memory: values, strings, padding, the
/// bounded forms and a va_list taken from a real varargs wrapper.
#[test]
fn the_printf_family_formats_over_guest_memory() {
    let files = [
        "print_sample.so",
        "print_sample_x64.so",
        "print_sample_arm32.so",
        "print_sample_i386.so",
    ];
    let hash = |text: &str| -> u64 {
        let mut h: u32 = 0;
        for b in text.bytes() {
            h = h.wrapping_mul(31).wrapping_add(b as u32);
        }
        h.wrapping_mul(100).wrapping_add(text.len() as u32) as u64
    };
    for file in files {
        let ctx = ElfContext::open(&heap_path(file)).expect("print fixture parses as ELF");
        let run = |name: &str| {
            let address = function_address(&ctx, name);
            emulate_function(&ctx.raw[..], address, &EmulationOptions::default())
                .unwrap_or_else(|e| panic!("{file} {name}: {e}"))
        };

        let line = run("emu_printf_line");
        assert!(
            line.returned,
            "{file}: stop {} ({:?})",
            line.stop_reason, line.fault
        );
        let expected = "n=42 hex=beef s=ok neg=-7\n";
        assert_eq!(
            line.return_value,
            expected.len() as u64,
            "{file}: printf count"
        );
        assert!(
            line.stub_notes
                .iter()
                .any(|note| note.contains("printf: n=42 hex=beef s=ok neg=-7")),
            "{file}: {:?}",
            line.stub_notes
        );

        let bounded = run("emu_snprintf_hash");
        assert!(bounded.returned, "{file}: {:?}", bounded.stub_notes);
        assert_eq!(
            bounded.return_value,
            hash("5/ab/ff"),
            "{file}: snprintf text"
        );

        let capped = run("emu_snprintf_capped");
        assert!(capped.returned, "{file}: {:?}", capped.stub_notes);
        assert_eq!(
            capped.return_value, 6295,
            "{file}: size 4 keeps \"abc\" and NUL"
        );

        let listed = run("emu_vsnprintf_hash");
        assert!(listed.returned, "{file}: {:?}", listed.stub_notes);
        assert_eq!(
            listed.return_value,
            hash("12|ok|Z"),
            "{file}: vsnprintf text"
        );

        // Two source bytes must stay two bytes on the way out.
        let raw = run("emu_snprintf_bytes");
        assert!(raw.returned, "{file}: {:?}", raw.stub_notes);
        assert_eq!(
            raw.return_value,
            2 * 1000 + 0xc3 * 256 + 0xa9,
            "{file}: a byte string is copied, not re-encoded"
        );

        // A huge width is clamped to one stub transfer instead of allocating it.
        let huge = run("emu_snprintf_huge");
        assert!(huge.returned, "{file}: {:?}", huge.stub_notes);
        assert_eq!(huge.return_value, 0x10_0000, "{file}: width clamped");
        assert!(
            huge.stub_notes.iter().any(|n| n.contains("clamped")),
            "{file}: the clamp is reported: {:?}",
            huge.stub_notes
        );

        // Doubles read from the vector bank or stack word pairs. ARM32 needs
        // FPEXC.EN set (the emulator does it), and the same text must come out.
        let float = run("emu_snprintf_float");
        assert!(float.returned, "{file}: {:?}", float.stub_notes);
        assert_eq!(
            float.return_value,
            hash("1.500|2.500000e+00|0.0001"),
            "{file}: %f/%e/%g text"
        );
        assert_eq!(
            float.stop_reason, "returned",
            "{file}: a float export finishes on its own `ret`: {:?}",
            float.fault
        );
        assert!(
            !float.stub_notes.iter().any(|n| n.contains("VFP")),
            "{file}: no note claims a missing VFP decoder: {:?}",
            float.stub_notes
        );

        let list_float = run("emu_vsnprintf_float");
        assert!(list_float.returned, "{file}: {:?}", list_float.stub_notes);
        assert_eq!(
            list_float.return_value,
            hash("-3.25/1.2e+03/100000"),
            "{file}: va_list doubles"
        );

        let printed = run("emu_printf_float");
        assert!(
            printed
                .stub_notes
                .iter()
                .any(|n| n.contains("f=2.2 g=1500")),
            "{file}: printf floats: {:?}",
            printed.stub_notes
        );
    }
}

fn jni_files() -> [&'static str; 3] {
    ["jni_sample.so", "jni_sample_x64.so", "jni_sample_arm32.so"]
}

#[test]
fn jni_onload_gets_a_vm_whose_get_env_answers() {
    for file in jni_files() {
        let run = heap_run(file, "JNI_OnLoad", EmulationOptions::default());
        assert!(
            run.returned,
            "{file}: stop {} ({:?}) {:?}",
            run.stop_reason, run.fault, run.stub_notes
        );
        assert_eq!(run.return_value, 0x0001_0006, "{file}: JNI version");
        let jni = run
            .jni
            .as_ref()
            .unwrap_or_else(|| panic!("{file}: no JNI report"));
        assert_eq!(jni.table, "vm", "{file}");
        assert!(jni.refused.is_none(), "{file}: {:?}", jni.refused);
        assert_eq!(
            jni.live_vm,
            elftrace::jni_bridge::has_live_vm(),
            "{file}: the report says whether a live JVM backs this process"
        );
        let served: Vec<&str> = jni.served.iter().map(|(name, _)| name.as_str()).collect();
        assert!(
            served.iter().any(|name| name.starts_with("GetEnv")),
            "{file}: {served:?}"
        );
        assert!(served.contains(&"GetVersion"), "{file}: {served:?}");
        assert!(served.contains(&"GetJavaVM"), "{file}: {served:?}");
    }
}

#[test]
fn a_java_native_gets_an_env_and_answers_the_calls_it_can() {
    for file in jni_files() {
        let run = heap_run(
            file,
            "Java_elftrace_probe_version",
            EmulationOptions::default(),
        );
        assert!(
            run.returned,
            "{file}: stop {} ({:?}) {:?}",
            run.stop_reason, run.fault, run.stub_notes
        );
        assert_eq!(run.return_value, 0x0001_0006, "{file}");
        let jni = run
            .jni
            .as_ref()
            .unwrap_or_else(|| panic!("{file}: no JNI report"));
        assert_eq!(jni.table, "env", "{file}");
        assert!(jni.refused.is_none(), "{file}: {:?}", jni.refused);
    }
}

#[test]
fn find_class_hands_out_a_named_class_handle() {
    for file in jni_files() {
        let run = heap_run(
            file,
            "Java_elftrace_probe_findClass",
            EmulationOptions::default(),
        );
        assert!(run.returned, "{file}: stop {}", run.stop_reason);
        assert_eq!(run.return_value, 1, "{file}: the handle is not null");
        let jni = run
            .jni
            .as_ref()
            .unwrap_or_else(|| panic!("{file}: no report"));
        assert!(jni.refused.is_none(), "{file}: {:?}", jni.refused);
        let served = jni
            .served
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .join(" | ");
        assert!(
            served.contains("FindClass (java/lang/Object)"),
            "{file}: {served}"
        );
    }
}

#[test]
fn method_and_field_lookups_are_handles_not_objects() {
    for file in jni_files() {
        let run = heap_run(
            file,
            "Java_elftrace_probe_members",
            EmulationOptions::default(),
        );
        assert!(run.returned, "{file}: stop {}", run.stop_reason);
        assert_eq!(run.return_value, 1, "{file}: every lookup answered");
        let jni = run
            .jni
            .as_ref()
            .unwrap_or_else(|| panic!("{file}: no report"));
        let served = jni
            .served
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .join(" | ");
        assert!(
            served.contains("GetMethodID (java/lang/String.length()I)"),
            "{file}: {served}"
        );
        assert!(
            served.contains("GetFieldID (java/lang/String.value[B)"),
            "{file}: {served}"
        );
        assert!(
            served.contains("RegisterNatives (1 methods)"),
            "{file}: {served}"
        );
        assert!(
            run.stub_notes
                .iter()
                .any(|note| note.contains("RegisterNatives: probe ()V")),
            "{file}: {:?}",
            run.stub_notes
        );
    }
}

#[test]
fn arm32_neon_vectors_execute_instead_of_being_rejected() {
    let path = format!(
        "{}/tests/fixtures/neon_sample_arm32.so",
        env!("CARGO_MANIFEST_DIR")
    );
    let ctx = ElfContext::open(&path).expect("neon fixture parses as ELF");
    let add = function_address(&ctx, "neon_add");
    let run = emulate_function(&ctx.raw[..], add, &EmulationOptions::default())
        .unwrap_or_else(|e| panic!("neon_add: {e}"));
    assert!(run.returned, "stop {} ({:?})", run.stop_reason, run.fault);
    assert!(
        !run.stop_reason.contains("INSN_INVALID"),
        "a vector add must decode: {:?}",
        run.stub_notes
    );
    let load = function_address(&ctx, "neon_load");
    let load_run = emulate_function(&ctx.raw[..], load, &EmulationOptions::default())
        .unwrap_or_else(|e| panic!("neon_load: {e}"));
    assert!(
        !load_run.stop_reason.contains("INSN_INVALID"),
        "a vector load must decode: {:?}",
        load_run.stub_notes
    );
}

#[test]
fn explicit_arguments_win_over_the_jni_table() {
    for file in jni_files() {
        let run = heap_run(file, "JNI_OnLoad", args(&[0x1000]));
        assert!(
            run.jni.is_none(),
            "{file}: the caller's argument list keeps its own first pointer"
        );
        assert!(
            run.stub_notes
                .iter()
                .any(|note| note.contains("not supplied")),
            "{file}: {:?}",
            run.stub_notes
        );
    }
}

#[test]
fn a_guest_string_survives_the_round_trip_unchanged() {
    for file in jni_files() {
        let run = heap_run(
            file,
            "Java_elftrace_probe_string",
            EmulationOptions::default(),
        );
        assert!(
            run.returned,
            "{file}: stop {} ({:?}) {:?}",
            run.stop_reason, run.fault, run.stub_notes
        );
        // The guest checks the bytes itself: UTF-8 length 6, UTF-16 length 5,
        // no copy, the same bytes after release, and answers 6.
        assert_eq!(run.return_value, 6, "{file}: {:?}", run.stub_notes);
        let jni = run
            .jni
            .as_ref()
            .unwrap_or_else(|| panic!("{file}: no JNI report"));
        assert!(jni.refused.is_none(), "{file}: {:?}", jni.refused);
        let served: Vec<&str> = jni.served.iter().map(|(name, _)| name.as_str()).collect();
        for name in [
            "NewStringUTF",
            "GetStringUTFLength",
            "GetStringUTFChars",
            "GetStringLength",
        ] {
            assert!(
                served.iter().any(|got| got.starts_with(name)),
                "{file}: {name} in {served:?}"
            );
        }
        assert!(
            served
                .iter()
                .any(|got| got.starts_with("ReleaseStringUTFChars")),
            "{file}: {served:?}"
        );
    }
}

#[test]
fn a_supplied_string_argument_reads_back_as_its_text() {
    for file in jni_files() {
        let opts = EmulationOptions {
            string_args: vec![(2, "héllo".to_string())],
            ..EmulationOptions::default()
        };
        let run = heap_run(file, "Java_elftrace_probe_arg_string", opts);
        assert!(
            run.returned,
            "{file}: stop {} ({:?}) {:?}",
            run.stop_reason, run.fault, run.stub_notes
        );
        // Six UTF-8 bytes summing to 795: 'h', 0xC3, 0xA9, 'l', 'l', 'o'.
        assert_eq!(run.return_value, 6795, "{file}: {:?}", run.stub_notes);

        // Nothing supplied: the slot stays null, which the native detects.
        let plain = heap_run(
            file,
            "Java_elftrace_probe_arg_string",
            EmulationOptions::default(),
        );
        assert!(plain.returned, "{file}: stop {}", plain.stop_reason);
        assert_eq!(plain.return_value as u32, u32::MAX, "{file}: null String");
    }
}

#[test]
fn a_string_argument_past_the_first_still_resolves() {
    // String handles carry their index in the low bits; a check that compared
    // the whole low half resolved only the first string a run created.
    for file in jni_files() {
        let opts = EmulationOptions {
            string_args: vec![(1, "first".to_string()), (2, "héllo".to_string())],
            ..EmulationOptions::default()
        };
        let run = heap_run(file, "Java_elftrace_probe_arg_string", opts);
        assert!(
            run.returned,
            "{file}: stop {} ({:?}) {:?}",
            run.stop_reason, run.fault, run.stub_notes
        );
        assert_eq!(run.return_value, 6795, "{file}: {:?}", run.stub_notes);
    }
}

#[test]
fn an_object_argument_carries_its_class_and_its_parents() {
    // The class travels with the handle, so GetObjectClass names it and
    // IsInstanceOf answers from it plus the real inheritance edges: an
    // Application is a Context, a String is an Object and never a Context.
    for file in jni_files() {
        for (class, expected) in [
            ("Landroid/app/Application;", 3),
            ("android.content.Context", 3),
            ("java/lang/String", 2),
        ] {
            let opts = EmulationOptions {
                object_args: vec![(2, class.to_string())],
                ..EmulationOptions::default()
            };
            let run = heap_run(file, "Java_elftrace_probe_object_class", opts);
            assert!(
                run.returned,
                "{file} {class}: stop {} ({:?}) {:?}",
                run.stop_reason, run.fault, run.stub_notes
            );
            assert_eq!(run.return_value, expected, "{file} {class}");
            let served = &run.jni.as_ref().expect("{file}: jni").served;
            assert!(
                served
                    .iter()
                    .any(|(key, _)| key.starts_with("IsInstanceOf (")),
                "{file} {class}: {served:?}"
            );
        }
    }
}

#[test]
fn a_class_handle_names_the_class_it_came_from() {
    for file in jni_files() {
        let opts = EmulationOptions {
            object_args: vec![(2, "android/app/Application".to_string())],
            ..EmulationOptions::default()
        };
        let run = heap_run(file, "Java_elftrace_probe_object_class", opts);
        assert!(run.returned, "{file}: stop {}", run.stop_reason);
        let served = &run.jni.as_ref().expect("jni").served;
        assert!(
            served
                .iter()
                .any(|(key, _)| key == "GetObjectClass (android/app/Application)"),
            "{file}: {served:?}"
        );
        assert!(
            served
                .iter()
                .any(|(key, _)| key
                    == "IsInstanceOf (android/app/Application, android/content/Context)"),
            "{file}: {served:?}"
        );
    }
}

#[test]
fn a_string_argument_is_a_string_and_an_object() {
    for file in jni_files() {
        let opts = EmulationOptions {
            string_args: vec![(2, "x".to_string())],
            ..EmulationOptions::default()
        };
        let run = heap_run(file, "Java_elftrace_probe_string_class", opts);
        assert!(
            run.returned,
            "{file}: stop {} ({:?}) {:?}",
            run.stop_reason, run.fault, run.stub_notes
        );
        // Bits: own class = 1, is a Context = 0, so a String gives 2.
        assert_eq!(
            run.return_value, 2,
            "{file}: a String is an Object, not a Context"
        );
    }
}

#[test]
fn is_instance_of_on_an_unknown_handle_is_refused() {
    for file in jni_files() {
        let run = heap_run(
            file,
            "Java_elftrace_probe_object_unknown",
            EmulationOptions::default(),
        );
        assert!(
            !run.returned,
            "{file}: answered for an object it never made"
        );
        assert_eq!(run.stop_reason, "jni_unsupported", "{file}");
        let refused = run
            .jni
            .as_ref()
            .and_then(|jni| jni.refused.clone())
            .unwrap_or_default();
        assert!(refused.contains("IsInstanceOf"), "{file}: {refused}");
    }
}

#[test]
fn a_context_answers_with_the_app_the_run_was_given() {
    // The values are the caller's: facts read from the APK, so no package is
    // invented and a probe can compare the exact text.
    for file in jni_files() {
        let env = JavaEnv {
            package_name: "com.example.probe".to_string(),
            code_path: "/data/app/com.example.probe-1/base.apk".to_string(),
        };
        let opts = EmulationOptions {
            object_args: vec![(2, "Landroid/content/Context;".to_string())],
            java_env: Some(env.clone()),
            ..EmulationOptions::default()
        };
        let run = heap_run(file, "Java_elftrace_probe_context_package", opts.clone());
        assert!(run.returned, "{file}: stop {}", run.stop_reason);
        assert_eq!(
            run.return_jstring.as_deref(),
            Some("com.example.probe"),
            "{file}: {:?}",
            run.stub_notes
        );
        let run = heap_run(file, "Java_elftrace_probe_context_code_path", opts);
        assert!(run.returned, "{file}: stop {}", run.stop_reason);
        assert_eq!(
            run.return_jstring.as_deref(),
            Some(env.code_path.as_str()),
            "{file}"
        );
    }
}

#[test]
fn a_class_receiver_names_the_class_it_stands_for() {
    for file in jni_files() {
        let opts = EmulationOptions {
            object_args: vec![(2, "android/app/Application".to_string())],
            ..EmulationOptions::default()
        };
        let run = heap_run(file, "Java_elftrace_probe_class_name", opts);
        assert!(run.returned, "{file}: stop {}", run.stop_reason);
        assert_eq!(
            run.return_jstring.as_deref(),
            Some("android.app.Application"),
            "{file}"
        );
    }
}

#[test]
fn a_context_method_without_java_env_is_refused() {
    for file in jni_files() {
        let opts = EmulationOptions {
            object_args: vec![(2, "Landroid/content/Context;".to_string())],
            ..EmulationOptions::default()
        };
        let run = heap_run(file, "Java_elftrace_probe_context_package", opts);
        assert!(
            !run.returned,
            "{file}: answered a package it was never given"
        );
        assert_eq!(run.stop_reason, "jni_unsupported", "{file}");
        let refused = run
            .jni
            .as_ref()
            .and_then(|jni| jni.refused.clone())
            .unwrap_or_default();
        assert!(
            refused.contains("getPackageName") && refused.contains("java_env"),
            "{file}: {refused}"
        );
    }
}

#[test]
fn an_unmodelled_context_method_is_refused_by_name() {
    for file in jni_files() {
        let opts = EmulationOptions {
            object_args: vec![(2, "Landroid/content/Context;".to_string())],
            java_env: Some(JavaEnv {
                package_name: "com.example.probe".to_string(),
                code_path: "/data/app/probe/base.apk".to_string(),
            }),
            ..EmulationOptions::default()
        };
        let run = heap_run(file, "Java_elftrace_probe_context_files_dir", opts);
        assert!(!run.returned, "{file}: answered a method it does not model");
        assert_eq!(run.stop_reason, "jni_unsupported", "{file}");
        let refused = run
            .jni
            .as_ref()
            .and_then(|jni| jni.refused.clone())
            .unwrap_or_default();
        assert!(refused.contains("getFilesDir"), "{file}: {refused}");
    }
}

#[test]
fn a_static_string_field_reads_the_assumed_build_value() {
    // `Build.MODEL` is answered from the documented Android build profile, and
    // the note says the value was assumed rather than measured on a device.
    for file in jni_files() {
        let run = heap_run(
            file,
            "Java_elftrace_probe_static_string",
            EmulationOptions::default(),
        );
        assert!(
            run.returned,
            "{file}: stop {} ({:?}) {:?}",
            run.stop_reason, run.fault, run.stub_notes
        );
        // "sdk_gphone64_arm64": 18 bytes, first byte 's'.
        assert_eq!(run.return_value, 18_115, "{file}: {:?}", run.stub_notes);
        let note = run
            .stub_notes
            .iter()
            .find(|note| note.contains("GetStaticObjectField"))
            .unwrap_or_else(|| panic!("{file}: no field note in {:?}", run.stub_notes));
        assert!(
            note.contains("Build.MODEL") && note.contains("assumed"),
            "{file}: {note}"
        );

        // A field the profile has no value for comes back null, not invented.
        let missing = heap_run(
            file,
            "Java_elftrace_probe_static_string_missing",
            EmulationOptions::default(),
        );
        assert!(missing.returned, "{file}: stop {}", missing.stop_reason);
        assert_eq!(missing.return_value, 1, "{file}: {:?}", missing.stub_notes);
    }
}

#[test]
fn a_string_handle_the_run_did_not_create_is_refused_by_name() {
    // Passing a plain address where a jstring belongs must stop the run and
    // name the call, never dereference it as if it were a host object.
    let file = "jni_sample.so";
    let run = heap_run(
        file,
        "Java_elftrace_probe_bad_string",
        EmulationOptions::default(),
    );
    assert!(!run.returned, "{file}: the run must stop");
    assert_eq!(run.stop_reason, "jni_unsupported", "{file}");
    let refused = run
        .jni
        .as_ref()
        .and_then(|jni| jni.refused.as_deref())
        .unwrap_or_else(|| panic!("{file}: no refusal in the report"));
    assert!(
        refused.contains("not a string this run created"),
        "{file}: {refused}"
    );
}

#[test]
fn concurrent_runs_in_one_process_all_reach_their_trap() {
    // Two Unicorn instances must not execute at once inside a process: the
    // second start used to return at its entry point without running, which
    // surfaced as a phantom `instruction_limit` under a parallel test run.
    let ctx = ElfContext::open(&heap_path("heap_sample.so")).expect("heap fixture parses");
    let address = function_address(&ctx, "emu_alloc_write");
    let raw = std::fs::read(heap_path("heap_sample.so")).expect("heap fixture is committed");
    let mut handles = Vec::new();
    for _ in 0..8 {
        let raw = raw.clone();
        handles.push(std::thread::spawn(move || {
            for _ in 0..8 {
                let run = emulate_function(&raw[..], address, &args(&[4]))
                    .expect("concurrent emulation starts");
                if run.stop_reason != "returned" {
                    return format!("stop {} at {:?}", run.stop_reason, run.fault);
                }
            }
            "ok".to_string()
        }));
    }
    for handle in handles {
        let result = handle.join().expect("worker thread");
        assert_eq!(result, "ok");
    }
}

#[test]
fn a_run_that_wait_for_the_process_lock_says_so() {
    // Unicorn cannot execute two instances at once, so a second run waits. The
    // panel would otherwise present that wait as the function being slow.
    let ctx = ElfContext::open(&heap_path("heap_sample.so")).expect("heap fixture parses");
    let address = function_address(&ctx, "emu_alloc_write");
    let raw = std::fs::read(heap_path("heap_sample.so")).expect("heap fixture is committed");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let waited = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let raw = raw.clone();
        let barrier = std::sync::Arc::clone(&barrier);
        let waited = std::sync::Arc::clone(&waited);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for _ in 0..4 {
                let run = emulate_function(&raw[..], address, &args(&[4]))
                    .expect("concurrent emulation starts");
                assert_eq!(run.stop_reason, "returned");
                if let Some(note) = run.lock_note {
                    assert!(note.contains("waited"), "note names the wait: {note}");
                    waited.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }));
    }
    for handle in handles {
        handle.join().expect("worker thread");
    }
    assert!(
        waited.load(std::sync::atomic::Ordering::Relaxed) > 0,
        "eight threads starting together must leave at least one run waiting"
    );
}

#[test]
fn array_slots_serve_guest_memory_and_references_stay_the_callers() {
    for file in jni_files() {
        let run = heap_run(
            file,
            "Java_elftrace_probe_arrays",
            EmulationOptions::default(),
        );
        assert!(
            run.returned,
            "{file}: stop {} ({:?}) {:?}",
            run.stop_reason, run.fault, run.stub_notes
        );
        assert_eq!(
            run.return_value, 4,
            "{file}: the write through GetIntArrayElements landed in the array"
        );
        let jni = run
            .jni
            .as_ref()
            .unwrap_or_else(|| panic!("{file}: no report"));
        assert!(jni.refused.is_none(), "{file}: {:?}", jni.refused);
        let served = jni
            .served
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .join(" | ");
        for expected in [
            "NewIntArray (4 elements)",
            "GetIntArrayElements",
            "SetByteArrayRegion (1+3)",
            "GetByteArrayRegion (1+3)",
            "NewGlobalRef",
            "IsSameObject",
        ] {
            assert!(
                served.contains(expected),
                "{file}: {expected} missing from {served}"
            );
        }
    }
}

#[test]
fn an_array_region_past_the_end_is_refused_by_name() {
    for file in jni_files() {
        let run = heap_run(
            file,
            "Java_elftrace_probe_bad_region",
            EmulationOptions::default(),
        );
        assert!(!run.returned, "{file}: a copy past the array must stop");
        assert_eq!(run.stop_reason, "jni_unsupported", "{file}");
        let refused = run
            .jni
            .as_ref()
            .and_then(|jni| jni.refused.clone())
            .unwrap_or_else(|| panic!("{file}: no refusal recorded"));
        assert!(
            refused.contains("GetByteArrayRegion") && refused.contains("past"),
            "{file}: {refused}"
        );
    }
}

#[test]
fn object_array_elements_store_the_callers_own_handles() {
    for file in jni_files() {
        let run = heap_run(
            file,
            "Java_elftrace_probe_object_array",
            EmulationOptions::default(),
        );
        assert!(
            run.returned,
            "{file}: stop {} ({:?}) {:?}",
            run.stop_reason, run.fault, run.stub_notes
        );
        assert_eq!(
            run.return_value, 7,
            "{file}: an element set to the caller's handle reads back, a cleared one is null"
        );
        let jni = run
            .jni
            .as_ref()
            .unwrap_or_else(|| panic!("{file}: no report"));
        assert!(jni.refused.is_none(), "{file}: {:?}", jni.refused);
        let served = jni
            .served
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .join(" | ");
        for expected in [
            "NewObjectArray (3 elements)",
            "GetObjectArrayElement (0)",
            "SetObjectArrayElement (1)",
        ] {
            assert!(
                served.contains(expected),
                "{file}: {expected} missing from {served}"
            );
        }
    }
}

#[test]
fn a_call_that_never_returns_stops_the_run_by_name() {
    for file in jni_files() {
        let run = heap_run(
            file,
            "Java_elftrace_probe_abort",
            EmulationOptions::default(),
        );
        assert!(!run.returned, "{file}: abort never returns");
        assert_eq!(run.stop_reason, "aborted", "{file}");
        let note = run
            .stub_notes
            .iter()
            .find(|n| n.contains("abort"))
            .unwrap_or_else(|| panic!("{file}: no note names abort: {:?}", run.stub_notes));
        assert!(note.contains("would have ended"), "{file}: {note}");
    }
}

#[test]
fn stop_at_halts_on_the_requested_instruction() {
    let ctx = fixture_context();
    let address = function_address(&ctx, "emu_add");
    let target = address + 4;
    let options = EmulationOptions {
        args: vec![2, 3],
        stop_at: Some(target),
        ..EmulationOptions::default()
    };
    let run = emulate_function(&ctx.raw[..], address, &options)
        .unwrap_or_else(|e| panic!("emu_add: {e}"));
    assert!(!run.returned, "stop_at must not report a normal return");
    assert_eq!(run.stop_reason, format!("reached target 0x{target:x}"));
    assert!(
        run.trace.iter().any(|step| step.address == address),
        "the trace must show the block that was running: {:?}",
        run.trace
    );
    // The trace names block starts, not every instruction: a target inside the
    // first block is named by stop_reason, not by a row of its own.
    assert_eq!(run.trace.first().map(|step| step.address), Some(address));
}

#[test]
fn stop_at_outside_an_executable_segment_is_refused() {
    let ctx = fixture_context();
    let address = function_address(&ctx, "emu_add");
    let options = EmulationOptions {
        stop_at: Some(address + 0x10_0000),
        ..EmulationOptions::default()
    };
    let error = emulate_function(&ctx.raw[..], address, &options)
        .expect_err("a stop address in no executable segment must be refused");
    assert!(
        error.contains("not inside an executable segment"),
        "{error}"
    );
}

#[test]
fn imported_objects_get_storage_and_unmodelled_calls_return_zero() {
    // `__progname` is an object imported through the GOT: the guest loads the
    // slot and dereferences it as a string. A code stub there would hand it the
    // `ret` opcode as a pointer and fault on the first byte.
    let run = heap_run(
        "data_imports.so",
        "progname_first",
        EmulationOptions::default(),
    );
    assert!(run.returned, "stop: {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(run.return_value, b'a' as u64, "the emulated process name");

    let run = heap_run(
        "data_imports.so",
        "progname_has_colon",
        EmulationOptions::default(),
    );
    assert!(run.returned, "stop: {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(run.return_value, 0, "no colon in an app process name");

    // A call the emulator cannot model must answer failure, not the callee's
    // own first argument: `while (fgets(..))` must terminate.
    let run = heap_run(
        "data_imports.so",
        "unmodelled_call",
        EmulationOptions::default(),
    );
    assert!(run.returned, "stop: {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(run.return_value, 0);
    assert!(
        run.stub_notes
            .iter()
            .any(|note| note.contains("missing_import") && note.contains("returns 0")),
        "the missing import is named: {:?}",
        run.stub_notes
    );
}

#[test]
fn dlsym_resolves_names_the_image_never_imported() {
    // A packed loader resolves `open`/`ptrace` through `dlsym` without importing
    // them, so there is no bound symbol to hand back. A null answer turns the
    // first call through the pointer into a jump to 0; the name instead gets its
    // own stub, which the same hook services (and the second `dlsym` reuses it).
    let run = heap_run(
        "data_imports.so",
        "dlsym_unimported",
        EmulationOptions::default(),
    );
    assert!(run.returned, "stop: {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(run.return_value, 0, "the unmodelled import answers 0");
    assert!(
        run.stub_notes
            .iter()
            .any(|note| note.contains("dlsym ptrace -> 0x")),
        "dlsym hands back a stub address, not null: {:?}",
        run.stub_notes
    );
    assert!(
        run.stub_notes
            .iter()
            .any(|note| note.contains("ptrace") && note.contains("returns 0")),
        "the new stub reaches the serviced import path: {:?}",
        run.stub_notes
    );
}
/// A Java native routinely takes more than eight parameters: AAPCS64 keeps the
/// first eight in x0-x7 and puts the rest at [sp], so the tenth argument has to
/// arrive where the callee reads it.
#[test]
fn arguments_past_the_registers_arrive_on_the_stack() {
    let ctx = ElfContext::open(&heap_path("many_args.so")).expect("fixture parses as ELF");
    let address = function_address(&ctx, "stack_args");
    let opts = args(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    let run = emulate_function(&ctx.raw[..], address, &opts)
        .unwrap_or_else(|e| panic!("stack args: {e}"));
    assert!(run.returned, "stop {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(run.return_value, 9 * 1000 + 10, "the two stack arguments");
}

/// A parameter the caller leaves out is zero, not whatever the setup call left
/// in the register: `emu_add(5)` after a setup call that used the second
/// argument must still add zero.
#[test]
fn a_missing_argument_is_zero_not_a_setup_calls_leftover() {
    let ctx = ElfContext::open(&heap_path("emu_sample.so")).expect("fixture parses as ELF");
    let address = function_address(&ctx, "emu_add");
    let opts = EmulationOptions {
        args: vec![5],
        setup: Some(SetupCall {
            address,
            args: vec![0, 42],
        }),
        ..EmulationOptions::default()
    };
    let run = emulate_function(&ctx.raw[..], address, &opts).expect("setup then add");
    assert!(run.returned, "stop {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(
        run.return_value, 5,
        "the missing second argument reads as 0, not the setup call's 42"
    );
}

/// A setup call at 0 would execute the ELF header as code; it is refused with a
/// message naming the mistake instead of reporting a fake success.
#[test]
fn a_setup_call_at_the_image_base_is_refused() {
    let ctx = ElfContext::open(&heap_path("emu_sample.so")).expect("fixture parses as ELF");
    let address = function_address(&ctx, "emu_add");
    let opts = EmulationOptions {
        args: vec![1, 2],
        setup: Some(SetupCall {
            address: 0,
            args: Vec::new(),
        }),
        ..EmulationOptions::default()
    };
    let error = emulate_function(&ctx.raw[..], address, &opts).expect_err("0 is not an entry");
    assert!(error.contains("image base"), "{error}");
}

/// A native that returns a `jstring` returns a handle, not a pointer: the report
/// resolves it back to the text, which is how a decrypted string is read out.
#[test]
fn a_returned_jstring_is_reported_as_its_text() {
    let ctx = ElfContext::open(&heap_path("string_return.so")).expect("fixture parses as ELF");
    let address = function_address(&ctx, "Java_elftrace_string_return");
    let run = emulate_function(&ctx.raw[..], address, &EmulationOptions::default())
        .unwrap_or_else(|e| panic!("string return: {e}"));
    assert!(run.returned, "stop {} ({:?})", run.stop_reason, run.fault);
    assert_eq!(
        run.return_jstring.as_deref(),
        Some("decrypted"),
        "the returned handle resolves to its text: {:#x} {:?}",
        run.return_value,
        run.stub_notes
    );
}

/// An ordinary integer return is not a string handle, so the report keeps
/// `return_jstring` empty instead of inventing text for it.
#[test]
fn an_integer_return_is_not_read_as_a_string_handle() {
    let ctx = ElfContext::open(&heap_path("many_args.so")).expect("fixture parses as ELF");
    let address = function_address(&ctx, "stack_args");
    let run = emulate_function(
        &ctx.raw[..],
        address,
        &args(&[0, 0, 0, 0, 0, 0, 0, 0, 1, 2]),
    )
    .expect("stack args run");
    assert_eq!(run.return_jstring, None, "{:#x}", run.return_value);
}

#[test]
fn executable_ranges_end_where_code_ends() {
    let ctx = fixture_context();
    let info = ctx.get_info().expect("fixture has section info");
    let expected = info
        .sections
        .iter()
        .filter(|s| s.flags.ends_with('X') && s.vaddr != 0)
        .map(|s| s.vaddr + s.size)
        .max()
        .expect("fixture has executable sections");

    let error = emulate_function(&ctx.raw[..], 0, &EmulationOptions::default()).unwrap_err();
    let listed = error
        .split("(executable ranges: ")
        .nth(1)
        .expect("rejection names the executable ranges")
        .trim_end_matches(')')
        .to_string();
    assert_ne!(listed, "none", "fixture has executable sections");
    let last = listed.rsplit(", ").next().expect("at least one range");
    let end = u64::from_str_radix(
        last.split('-')
            .nth(1)
            .expect("range is start-end")
            .trim_start_matches("0x"),
        16,
    )
    .expect("range end parses as hex");
    assert_eq!(
        end, expected,
        "the listed executable range must end at the last executable section, not at start+end"
    );
}

#[test]
fn a_cancelled_token_stops_the_run() {
    let token = elftrace::request::token("emulate_function");
    assert!(elftrace::request::cancel_token(token), "the token is fresh");
    let ctx = fixture_context();
    let address = function_address(&ctx, "emu_add");
    let run = elftrace::request::with_token(token, || {
        emulate_function(&ctx.raw[..], address, &args(&[2, 3]))
    })
    .expect("cancel still returns a report");
    assert_eq!(run.stop_reason, "cancelled");
    assert!(!run.returned);
}

/// `int *third = &table[2]` is a symbol relocation with an addend: explicit on
/// AArch64, stored in the relocated word on ARM32.
#[test]
fn a_pointer_into_the_middle_of_an_exported_table_keeps_its_offset() {
    for file in ["emu_loader.so", "emu_loader_arm32.so"] {
        let run = heap_run(file, "read_third", EmulationOptions::default());
        assert!(
            run.returned,
            "{file}: stop {} ({:?})",
            run.stop_reason, run.fault
        );
        assert_eq!(run.return_value, 33, "{file}");
    }
}

#[test]
fn a_run_that_uses_up_its_time_says_timeout() {
    let opts = EmulationOptions {
        timeout_ms: 50,
        max_instructions: MAX_INSTRUCTIONS_LIMIT,
        ..EmulationOptions::default()
    };
    let run = heap_run("emu_loader.so", "spin", opts);
    // A very fast host may run out of instructions first.
    assert!(!run.returned);
    if run.stop_reason != "instruction_limit" {
        assert_eq!(run.stop_reason, "timeout");
    }
}

/// Arguments nine and up go to the stack, where they used to land on top of the
/// stack string.
#[test]
fn stack_arguments_do_not_overwrite_the_stack_string() {
    let opts = EmulationOptions {
        stack_string: Some("keep me whole, please".to_string()),
        // The string sits in the last page of the stack.
        output_from: Some((0x7_0003_F000, 21)),
        ..args(&[1, 2, 3, 4, 5, 6, 7, 8, 9])
    };
    let run = heap_run("many_args.so", "stack_args", opts);
    assert!(run.returned, "stop {} ({:?})", run.stop_reason, run.fault);
    // The string is argument one, so 8 and 9 are the two on the stack.
    assert_eq!(run.return_value, 8 * 1000 + 9);
    assert_eq!(run.output.as_deref(), Some(&b"keep me whole, please"[..]));
}

#[test]
fn a_setup_call_runs_in_its_own_instruction_set() {
    let ctx = arm32_context();
    let opts = EmulationOptions {
        setup: Some(SetupCall {
            address: function_address(&ctx, "arm_entry"),
            args: vec![4],
        }),
        ..args(&[3])
    };
    // The target is Thumb code, the setup function ARM code.
    let run = arm32_run("thumb_entry", opts);
    assert_eq!(run.return_value, 21, "{:?}", run.setup_note);
    let note = run.setup_note.unwrap();
    assert!(note.ends_with("returned 0xd"), "{note}");
}

#[test]
fn a_setup_call_that_aborts_does_not_mark_the_run_as_aborted() {
    for file in jni_files() {
        let ctx = ElfContext::open(&heap_path(file)).unwrap();
        let opts = EmulationOptions {
            setup: Some(SetupCall {
                address: function_address(&ctx, "Java_elftrace_probe_abort"),
                args: Vec::new(),
            }),
            ..EmulationOptions::default()
        };
        let run = heap_run(file, "JNI_OnLoad", opts);
        assert!(run.returned, "{file}: stop {}", run.stop_reason);
        let note = run.setup_note.unwrap();
        assert!(
            note.contains("did not finish") && note.contains("abort"),
            "{file}: {note}"
        );
    }
}
