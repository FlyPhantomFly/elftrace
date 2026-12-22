//! The assembler behind `assemble`, `patch` and the app's Assemble dialog:
//! against the NDK's assembler (`tests/fixtures_src/assembler.txt`), against the
//! listings of the fixtures, and what a patch leaves in the code.

use elftrace::assembler::{assemble, Mode};
use elftrace::decompiler::find_function_range;
use elftrace::disasm::disassemble;
use elftrace::elf_parser::ElfContext;
use elftrace::patcher::{assemble_and_patch, patch_ideas, plan_patch};

fn fixture(name: &str) -> ElfContext {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    ElfContext::open(&path).unwrap()
}

fn listing(mode: Mode, bytes: &[u8], address: u64) -> Vec<String> {
    let (machine, thumb) = match mode {
        Mode::Arm64 => (183, false),
        Mode::Arm => (40, false),
        Mode::Thumb => (40, true),
        Mode::X64 => (62, false),
        Mode::X86 => (3, false),
    };
    let code = disassemble(bytes, address, bytes.len() as u64, machine, thumb).unwrap();
    let texts = code.data.iter();
    texts
        .map(|i| format!("{} {}", i.mnemonic, i.op_str).trim().to_string())
        .collect()
}

#[test]
fn agrees_with_the_assembler_of_the_ndk() {
    let path = format!(
        "{}/tests/fixtures/assembler.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    let cases = std::fs::read_to_string(path).unwrap();
    let mut mode = Mode::Arm64;
    let (mut count, mut wrong) = (0, Vec::new());
    for line in cases.lines() {
        if let Some(arch) = line.strip_prefix('[') {
            mode = match arch.trim_end_matches(']') {
                "aarch64" => Mode::Arm64,
                "arm" => Mode::Arm,
                "thumb" => Mode::Thumb,
                "x86_64" => Mode::X64,
                _ => Mode::X86,
            };
            continue;
        }
        let (hex, text) = line.split_once('|').unwrap();
        // Words are printed as numbers: turn each around.
        let expected: Vec<u8> = hex
            .split(' ')
            .flat_map(|unit| {
                let bytes: Vec<u8> = (0..unit.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&unit[at..at + 2], 16).unwrap())
                    .collect();
                bytes.into_iter().rev()
            })
            .collect();
        count += 1;
        match assemble(mode, text, 0x1000) {
            Ok(bytes) if bytes == expected => {}
            other => {
                // `mov r0, #-1` has two encodings on some machines.
                let same = other
                    .as_ref()
                    .is_ok_and(|b| listing(mode, b, 0x1000) == listing(mode, &expected, 0x1000));
                if !same {
                    wrong.push(format!(
                        "{mode:?} {text}: {expected:02x?}, not {other:02x?}"
                    ));
                }
            }
        }
    }
    assert!(count > 400, "{count}");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_listing_assembles_to_what_it_came_from() {
    for arch in ["aarch64", "arm", "thumb", "x86_64", "i686"] {
        let (mut good, mut refused, mut wrong) = (0, Vec::new(), Vec::new());
        for source in ["switches", "roundtrip"] {
            for level in ["O0", "O1", "O2"] {
                // Switches come without O1, round trips without O0.
                if (source, level) == ("switches", "O1") || (source, level) == ("roundtrip", "O0") {
                    continue;
                }
                let ctx = fixture(&format!("{source}_{arch}_{level}.so"));
                let machine = ctx.get_info().unwrap().e_machine;
                for symbol in ctx.syms_map.values() {
                    if symbol.size == 0 || !ctx.is_executable_address(symbol.value) {
                        continue;
                    }
                    let range = find_function_range(&ctx, symbol.value);
                    let mode = Mode::of(machine, range.thumb).unwrap();
                    let at = ctx.vaddr_to_offset(range.start).unwrap() as usize;
                    let code = &ctx.raw[at..at + range.size as usize];
                    let code = disassemble(code, range.start, range.size, machine, range.thumb);
                    for ins in code.unwrap().data {
                        let text = format!("{} {}", ins.mnemonic, ins.op_str);
                        match assemble(mode, &text, ins.address) {
                            Ok(bytes) if bytes == ins.bytes => good += 1,
                            Ok(bytes) if listing(mode, &bytes, ins.address) == [text.trim()] => {
                                good += 1;
                            }
                            Ok(bytes) => wrong.push(format!(
                                "{:x} {text} {:02x?} {bytes:02x?}",
                                ins.address, ins.bytes
                            )),
                            Err(_) => refused.push(text),
                        }
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{arch}: {}", wrong.join("\n"));
        // Data between the code, instructions in IT blocks and floating point.
        let share = refused.len() * 100 / good;
        assert!(good > 1000 && share < 8, "{arch}: {good}, {refused:?}");
    }
}

#[test]
fn branches_reach_their_target_or_say_that_they_do_not() {
    let shown = |mode, text: &str, at: u64| {
        let bytes = assemble(mode, text, at).unwrap();
        listing(mode, &bytes, at).join("; ")
    };
    for (mode, text) in [
        (Mode::Arm64, "b #0x100"),
        (Mode::Arm64, "b.lo #0x21000"),
        (Mode::Arm64, "tbnz w3, #5, #0x20ffc"),
        (Mode::Arm64, "cbz x1, #0x20000"),
        (Mode::Arm64, "adrp x0, #0x123000"),
        (Mode::Arm, "bl #0x1000"),
        (Mode::Arm, "bne #0x30000"),
        (Mode::Arm, "blx #0x30002"),
        (Mode::Thumb, "b #0x20100"),
        (Mode::Thumb, "beq #0x1ff80"),
        (Mode::Thumb, "bne.w #0x40000"),
        (Mode::Thumb, "bl #0x500000"),
        (Mode::Thumb, "blx #0x1000"),
        (Mode::Thumb, "cbz r0, #0x20010"),
        (Mode::X64, "jne 0x20010"),
        (Mode::X64, "jg 0x100"),
        (Mode::X64, "jmp 0x90000"),
        (Mode::X86, "call 0x1000"),
    ] {
        assert_eq!(shown(mode, text, 0x20000), text, "{mode:?}");
    }
    assert_eq!(assemble(Mode::X64, "jmp 0x1010", 0x1000).unwrap().len(), 2);
    for (mode, text, part) in [
        (Mode::Arm64, "b.eq #0x10000000", "out of range"),
        (Mode::Arm64, "b #0x1002", "multiple of 4"),
        (Mode::Thumb, "cbz r0, #0x10", "further on"),
        (Mode::Thumb, "beq.n #0x9000", "no 2-byte form"),
        (Mode::X64, "jmp 0x7fffffffffff", "2 GB"),
        (Mode::Arm64, "mov w0, #0x12345678", "one mov"),
        (Mode::Arm64, "mov x0, w1", "x and w"),
        (Mode::Arm64, "add x0, x1, #0x1001", "does not fit"),
        (Mode::Arm64, "ldr x0, [x1, #0x8001]", "multiple of 8"),
        (Mode::Arm, "mov r0, #0x12345678", "movw"),
        (Mode::Thumb, "moveq r0, r1", "IT block"),
        (Mode::X86, "mov rax, 1", "64-bit"),
        (Mode::X64, "mov ah, r8b", "cannot be used"),
        (Mode::X64, "mov eax, cx", "different sizes"),
        (Mode::X64, "mov [rdi], 1", "how large"),
        (Mode::X64, "add rax, 0x123456789", "64 bits"),
        (Mode::X64, "movups xmm0, [rax]", "xmm0"),
        (Mode::Arm64, "fadd d0, d1, d2", "not supported"),
        (Mode::Arm64, "ldr x0, [x1", "bracket"),
        (Mode::Arm64, "add x0,, x1", "missing"),
    ] {
        let error = assemble(mode, text, 0x1000).unwrap_err();
        assert!(error.contains(part), "{text}: {error}");
        assert!(error.contains(text), "names the instruction: {error}");
    }
}

fn address(ctx: &ElfContext, name: &str) -> u64 {
    let mut symbols = ctx.syms_map.values();
    symbols.find(|s| s.sym == name).expect(name).value
}

/// The first instruction of `name` that `wanted` accepts.
fn find(ctx: &ElfContext, name: &str, wanted: impl Fn(&str) -> bool) -> (u64, String, usize) {
    let range = find_function_range(ctx, address(ctx, name));
    let at = ctx.vaddr_to_offset(range.start).unwrap() as usize;
    let machine = ctx.get_info().unwrap().e_machine;
    let code = &ctx.raw[at..at + range.size as usize];
    let code = disassemble(code, range.start, range.size, machine, range.thumb).unwrap();
    let ins = code.data.iter().find(|i| wanted(&i.mnemonic)).unwrap();
    let text = format!("{} {}", ins.mnemonic, ins.op_str);
    (ins.address, text, ins.bytes.len())
}

#[test]
fn a_shorter_patch_leaves_nothing_of_the_old_instruction() {
    let mut ctx = fixture("switches_x86_64_O2.so");
    let (call, text, length) = find(&ctx, "tail_frame", |m| m == "call");
    assert_eq!(length, 5);
    let plan = plan_patch(&ctx, call, "xor eax, eax").unwrap();
    assert_eq!(plan.replaces, [text.as_str()]);
    assert_eq!((plan.bytes.len(), plan.padding), (5, 3));
    assert_eq!(plan.text, ["xor eax, eax", "nop", "nop", "nop"]);
    // Raw bytes are taken as they are.
    assert_eq!(plan_patch(&ctx, call, "31 c0").unwrap().bytes.len(), 2);

    let before = ctx.raw.to_vec();
    let result = assemble_and_patch(&mut ctx, call, "xor eax, eax");
    assert!(result.success, "{result:?}");
    assert_eq!(result.original_bytes.len(), 5);
    assert_eq!(ctx.undo_last(), Some(call));
    assert_eq!(ctx.raw.to_vec(), before, "one undo takes it all back");
}

#[test]
fn the_instruction_set_follows_the_address() {
    for (name, bytes) in [
        ("switches_arm_O2.so", &[0x00, 0x00, 0xa0, 0xe3][..]),
        ("switches_thumb_O2.so", &[0x4f, 0xf0, 0x00, 0x00][..]),
    ] {
        let ctx = fixture(name);
        // A Thumb symbol has bit 0 set.
        let at = address(&ctx, "sw_dense");
        let plan = plan_patch(&ctx, at, "mov r0, #0").unwrap();
        assert_eq!(plan.bytes[..4], *bytes, "{name}");
        assert_eq!(plan.address, at & !1);
    }
}

#[test]
fn ideas_suit_the_instruction_and_fit_into_it() {
    for arch in ["aarch64", "arm", "thumb", "x86_64", "i686"] {
        let mut ctx = fixture(&format!("switches_{arch}_O0.so"));
        let conditional = |m: &str| match arch {
            "aarch64" => m.starts_with("b.") || m.starts_with("cb"),
            "x86_64" | "i686" => m.starts_with('j') && m != "jmp",
            _ => m.len() > 2 && m.starts_with('b') && !m.starts_with("bl") && m != "bic",
        };
        let (branch, text, length) = find(&ctx, "sw_loop", conditional);
        let ideas = patch_ideas(&ctx, branch);
        let kinds: Vec<&str> = ideas.iter().map(|i| i.kind).collect();
        assert_eq!(kinds, ["always", "never", "invert"], "{arch} {text}");
        for idea in &ideas {
            let plan = plan_patch(&ctx, branch, &idea.instruction).unwrap();
            assert_eq!(plan.bytes.len(), length, "{arch} {idea:?}");
        }
        // Twice inverted is the instruction itself.
        let result = assemble_and_patch(&mut ctx, branch, &ideas[2].instruction);
        assert!(result.success, "{result:?}");
        let again = patch_ideas(&ctx, branch).remove(2).instruction;
        assert_eq!(again.trim(), text.trim(), "{arch}");

        let call = |m: &str| matches!(m, "bl" | "blx" | "call");
        let (call, text, length) = find(&ctx, "tail_frame", call);
        let ideas = patch_ideas(&ctx, call);
        let kinds: Vec<&str> = ideas.iter().map(|i| i.kind).collect();
        assert_eq!(kinds, ["skip", "skip_false", "skip_true"], "{arch} {text}");
        for idea in &ideas {
            let plan = plan_patch(&ctx, call, &idea.instruction).unwrap();
            assert_eq!(plan.bytes.len(), length, "{arch} {idea:?}");
            assert_eq!(plan.replaces.len(), 1);
        }
        let plain = |m: &str| m.starts_with("mov") || m.starts_with("str");
        let (plain, ..) = find(&ctx, "tail_frame", plain);
        assert!(patch_ideas(&ctx, plain).is_empty());
    }
}

#[test]
fn damaged_text_is_an_error_and_never_a_crash() {
    let path = format!(
        "{}/tests/fixtures/assembler.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    let cases = std::fs::read_to_string(path).unwrap();
    let odd = [
        "#",
        "[",
        "]",
        "{",
        "}",
        "!",
        ",",
        "-",
        "0",
        "9",
        "#-1",
        "é",
        " ",
        "*",
        "+",
        "sp",
        "xzr",
        "0xffffffffffffffff",
        "-0x8000000000000000",
        "99999999999999999999999999",
        "lsl #64",
        ":",
    ];
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % below as u64) as usize
    };
    for line in cases.lines().filter_map(|line| line.split_once('|')) {
        for _ in 0..200 {
            let mut text: Vec<char> = line.1.chars().collect();
            for _ in 0..1 + next(3) {
                let at = next(text.len() + 1);
                if next(2) == 0 {
                    text.drain(at..(at + next(4)).min(text.len()));
                }
                let at = at.min(text.len());
                text.splice(at..at, odd[next(odd.len())].chars());
            }
            let text: String = text.into_iter().collect();
            for mode in [Mode::Arm64, Mode::Arm, Mode::Thumb, Mode::X86, Mode::X64] {
                for address in [0, 0x1002, u64::MAX - 3] {
                    if let Ok(bytes) = assemble(mode, &text, address) {
                        assert!(bytes.len() < 64 * 16, "{text}");
                    }
                }
            }
        }
    }
}
