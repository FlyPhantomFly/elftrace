//! Fixture tests for the two ways symbols enter `ElfContext`:
//!
//! * `.symtab` — a local-only symbol that exists nowhere in `.dynsym` must
//!   still show up in `get_info().syms`. Regression guard for the shadowed
//!   symbol table that `get_info` used to build and throw away.
//! * discovery — a stripped function that is only reachable through a direct
//!   `bl` must be recovered as `sub_XXXXXXXX`.

use elftrace::discovery::scan_region_for_calls;
use elftrace::elf_parser::ElfContext;
use std::collections::HashSet;

/// Offsets in the synthetic ELF built by [`fixture_elf`].
const TEXT_ADDR: u64 = 0x1000;
const TEXT_OFF: usize = 0x40;
const TEXT_SIZE: usize = 0x20;
const SYMTAB_OFF: usize = 0x60;
const STRTAB_OFF: usize = 0x90;
const SHSTRTAB_OFF: usize = 0xa0;
const SHOFF: usize = 0xc8;

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Minimal ELF64 AArch64 object with:
/// * `.text` at 0x1000: `ret`, `bl 0x1010`, then `nop`s
/// * `.symtab` holding one LOCAL FUNC `local_helper` @ 0x1000 (not in .dynsym)
/// * no program headers (so discovery falls back to code sections)
fn fixture_elf() -> Vec<u8> {
    let mut buf = vec![0u8; SHOFF + 5 * 64];

    // e_ident
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    put_u32(&mut buf, 16, 3); // ET_DYN
    put_u16(&mut buf, 18, 183); // EM_AARCH64
    put_u32(&mut buf, 20, 1);
    put_u64(&mut buf, 24, TEXT_ADDR); // e_entry
    put_u64(&mut buf, 32, 0); // e_phoff
    put_u64(&mut buf, 40, SHOFF as u64); // e_shoff
    put_u32(&mut buf, 48, 0); // e_flags
    put_u16(&mut buf, 52, 64); // e_ehsize
    put_u16(&mut buf, 54, 0); // e_phentsize
    put_u16(&mut buf, 56, 0); // e_phnum
    put_u16(&mut buf, 58, 64); // e_shentsize
    put_u16(&mut buf, 60, 5); // e_shnum
    put_u16(&mut buf, 62, 4); // e_shstrndx

    // .text: ret; bl 0x1010 (offset 0xC => imm26 = 3); nop * 6
    let text = TEXT_OFF;
    put_u32(&mut buf, text, 0xd65f_03c0);
    put_u32(&mut buf, text + 4, 0x9400_0003);
    for i in 2..(TEXT_SIZE / 4) {
        put_u32(&mut buf, text + i * 4, 0xd503_201f);
    }

    // .symtab: null entry + local_helper
    put_u32(&mut buf, SYMTAB_OFF + 24, 1); // st_name -> "\0local_helper"
    buf[SYMTAB_OFF + 24 + 4] = 0x02; // STB_LOCAL | STT_FUNC
    put_u16(&mut buf, SYMTAB_OFF + 24 + 6, 1); // st_shndx = .text
    put_u64(&mut buf, SYMTAB_OFF + 24 + 8, TEXT_ADDR);
    put_u64(&mut buf, SYMTAB_OFF + 24 + 16, 0x10);

    // .strtab
    buf[STRTAB_OFF..STRTAB_OFF + 14].copy_from_slice(b"\0local_helper\0");
    // .shstrtab
    let shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
    buf[SHSTRTAB_OFF..SHSTRTAB_OFF + shstr.len()].copy_from_slice(shstr);

    let sh = |i: usize| SHOFF + i * 64;
    // [1] .text
    put_u32(&mut buf, sh(1), 1); // sh_name
    put_u32(&mut buf, sh(1) + 4, 1); // SHT_PROGBITS
    put_u64(&mut buf, sh(1) + 8, 0x6); // SHF_ALLOC | SHF_EXECINSTR
    put_u64(&mut buf, sh(1) + 16, TEXT_ADDR);
    put_u64(&mut buf, sh(1) + 24, TEXT_OFF as u64);
    put_u64(&mut buf, sh(1) + 32, TEXT_SIZE as u64);
    put_u64(&mut buf, sh(1) + 48, 4);
    // [2] .symtab
    put_u32(&mut buf, sh(2), 7);
    put_u32(&mut buf, sh(2) + 4, 2); // SHT_SYMTAB
    put_u64(&mut buf, sh(2) + 24, SYMTAB_OFF as u64);
    put_u64(&mut buf, sh(2) + 32, 48);
    put_u32(&mut buf, sh(2) + 40, 3); // sh_link -> .strtab
    put_u32(&mut buf, sh(2) + 44, 2); // sh_info -> first global
    put_u64(&mut buf, sh(2) + 48, 8);
    put_u64(&mut buf, sh(2) + 56, 24);
    // [3] .strtab
    put_u32(&mut buf, sh(3), 15);
    put_u32(&mut buf, sh(3) + 4, 3); // SHT_STRTAB
    put_u64(&mut buf, sh(3) + 24, STRTAB_OFF as u64);
    put_u64(&mut buf, sh(3) + 32, 14);
    put_u64(&mut buf, sh(3) + 48, 1);
    // [4] .shstrtab
    put_u32(&mut buf, sh(4), 23);
    put_u32(&mut buf, sh(4) + 4, 3);
    put_u64(&mut buf, sh(4) + 24, SHSTRTAB_OFF as u64);
    put_u64(&mut buf, sh(4) + 32, shstr.len() as u64);
    put_u64(&mut buf, sh(4) + 48, 1);

    buf
}

fn write_fixture(name: &str) -> String {
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, fixture_elf()).unwrap();
    path.to_string_lossy().into_owned()
}

fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn test_symtab_local_symbol_is_visible_in_info() {
    let path = write_fixture("elftrace_symtab_fixture.so");
    let ctx = ElfContext::open(&path).expect("fixture ELF should open");
    let info = ctx.get_info().expect("fixture ELF should parse");
    let sym = info
        .syms
        .iter()
        .find(|s| s.sym == "local_helper")
        .unwrap_or_else(|| {
            panic!(
                "local .symtab symbol missing; symbols seen: {:?}",
                info.syms.iter().map(|s| &s.sym).collect::<Vec<_>>()
            )
        });
    assert_eq!(sym.value, TEXT_ADDR);
    assert_eq!(sym.size, 0x10);
}

#[test]
fn test_scan_aarch64_bl_is_collected() {
    let mut out = HashSet::new();
    // ret; bl 0x1100 (from 0x1004: +0xFC => imm26 = 0x3F)
    let mut code = Vec::new();
    code.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());
    code.extend_from_slice(&0x9400_003fu32.to_le_bytes());
    scan_region_for_calls(183, 0x1000, &code, &mut out);
    assert_eq!(out.into_iter().collect::<Vec<_>>(), vec![0x1100u64]);
}

#[test]
fn test_scan_thumb_bl_is_collected() {
    let mut out = HashSet::new();
    // bl 0x2100 from 0x2000 (thumb target bit set on the branch)
    let code = [0x00u8, 0xf0, 0x7e, 0xf8];
    scan_region_for_calls(40, 0x2000, &code, &mut out);
    assert_eq!(out.into_iter().collect::<Vec<_>>(), vec![0x2101u64]);
}

#[test]
fn test_discover_functions_recovers_bl_target() {
    let path = write_fixture("elftrace_discovery_fixture.so");
    let mut ctx = ElfContext::open(&path).expect("fixture ELF should open");
    let report = ctx.discover_functions(1 << 20);

    assert_eq!(report.added, 1, "one unstripped call target expected");
    let f = &report.functions[0];
    assert_eq!(f.address, 0x1010);
    assert_eq!(f.name, "sub_00001010");
    assert_eq!(f.size, 0x10, "size is the distance to the end of .text");

    let info = ctx.get_info().expect("info after discovery");
    assert!(info.syms.iter().any(|s| s.sym == "local_helper"));
}

#[test]
fn test_scan_for_function_end_aarch64_bounds_at_ret() {
    use elftrace::discovery::{is_aarch64_fp_prologue, scan_for_function_end_aarch64};

    // Prologue check: stp x29, x30, [sp, #-16]! => 0xA9BF7BFD (little-endian
    // encoding: opc=10, imm7=-2, Rt2=30, Rn=31, Rt=29).
    assert!(is_aarch64_fp_prologue(0xA9BF_7BFD));
    assert!(!is_aarch64_fp_prologue(0xD65F_03C0)); // ret

    // Function at 0x1000: stp prologue, add, ret, then junk (another prologue).
    let mut code = Vec::new();
    code.extend_from_slice(&0xA9BF_7BFDu32.to_le_bytes()); // stp x29,x30
    code.extend_from_slice(&0x9100_4000u32.to_le_bytes()); // add x0, x0, #0x10
    code.extend_from_slice(&0xD65F_03C0u32.to_le_bytes()); // ret
    code.extend_from_slice(&0xA9BF_7BFDu32.to_le_bytes()); // next prologue

    let end = scan_for_function_end_aarch64(0x1000, &code, 0x1000, None);
    assert_eq!(end, Some(0x1000 + 12), "end should be just past the ret");

    // With a next_start before the ret, no ret is seen in range: None, and
    // the caller falls back to the distance-to-next-start size.
    let end2 = scan_for_function_end_aarch64(0x1000, &code, 0x1000, Some(0x1008));
    assert_eq!(end2, None);
}

/// A library the NDK compiler built, stripped: the pointers in its vtables are
/// zero in the file, and one method is reachable through the vtable only.
#[test]
fn vtables_and_unwind_entries_of_a_real_library_are_recovered() {
    for name in ["cpp_classes.so", "cpp_classes_arm32.so"] {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        let ctx = ElfContext::open(&path).unwrap();
        let report = elftrace::discovery::discover(&ctx, 1 << 20);
        let names: Vec<&str> = report.vtables.iter().map(|(_, n)| n.as_str()).collect();
        for expected in [
            "vtable for media::Decoder",
            "media::Decoder::vf0",
            "media::Decoder::vf1",
            "vtable for Session",
        ] {
            assert!(names.contains(&expected), "{name}: {names:?}");
        }
        assert!(
            names
                .iter()
                .any(|n| n.starts_with("vtable for Session [base +")),
            "{name}: the second base has its own table: {names:?}"
        );
    }
    let path = format!(
        "{}/tests/fixtures/cpp_classes.so",
        env!("CARGO_MANIFEST_DIR")
    );
    let ctx = ElfContext::open(&path).unwrap();
    let report = elftrace::discovery::discover(&ctx, 1 << 20);
    let exported = ctx
        .syms_map
        .values()
        .find(|s| s.sym == "make_session")
        .unwrap();
    assert_eq!(
        report.fde_sizes.get(&exported.value),
        Some(&exported.size),
        "the unwind entry starts and ends where the symbol does"
    );
    // The slots hold what the loader would write: the virtual functions, found
    // through their unwind entries alone.
    assert!(
        report.functions.len() >= 4,
        "virtual functions: {:?}",
        report.functions
    );
    for function in &report.functions {
        assert_eq!(
            report.fde_sizes.get(&function.address),
            Some(&function.size)
        );
    }
}

/// A Thumb `bl` leads to Thumb code, so the function it finds is Thumb too.
#[test]
fn functions_called_from_thumb_code_are_thumb() {
    let path = format!(
        "{}/tests/fixtures/arm32_stripped.so",
        env!("CARGO_MANIFEST_DIR")
    );
    let ctx = ElfContext::open(&path).unwrap();
    let report = elftrace::discovery::discover(&ctx, 1 << 20);
    assert!(report.functions.iter().any(|f| f.thumb));
}

#[test]
fn an_x86_sweep_goes_on_after_bytes_it_cannot_decode() {
    // call +0x10; two invalid bytes (`06` does not exist in 64-bit mode);
    // call +0x20.
    let code = [0xe8, 0x10, 0, 0, 0, 0x06, 0x06, 0xe8, 0x20, 0, 0, 0, 0xc3];
    let mut out = HashSet::new();
    scan_region_for_calls(62, 0x1000, &code, &mut out);
    assert_eq!(out, HashSet::from([0x1015, 0x102c]));
}

#[test]
fn string_references_are_found_and_overwritten_registers_forgotten() {
    use elftrace::discovery::scan_string_refs_aarch64;
    // Encodings checked with an assembler.
    let code: Vec<u8> = [
        0xb000_0000u32, // 1000: adrp x0, 0x2000
        0x9100_d000,    // 1004: add  x0, x0, #0x34     -> 0x2034
        0xb000_0001,    // 1008: adrp x1, 0x2000
        0xf940_1c22,    // 100c: ldr  x2, [x1, #0x38]   -> 0x2038
        0xaa03_03e1,    // 1010: mov  x1, x3
        0x9100_d024,    // 1014: add  x4, x1, #0x34     x1 is no longer the page
        0xb000_0005,    // 1018: adrp x5, 0x2000
        0x9400_0010,    // 101c: bl   ...
        0x9100_d0a5,    // 1020: add  x5, x5, #0x34     lost in the call
        0xd65f_03c0,    // 1024: ret
        0xd503_201f,    // 1028: nop
    ]
    .iter()
    .flat_map(|word| word.to_le_bytes())
    .collect();
    let out = scan_string_refs_aarch64(0x1000, &code, (0x2000, 0x2100), |_| true);
    assert_eq!(out, vec![(0x2034, 0x1004), (0x2038, 0x100c)]);
}

#[test]
fn an_unwind_entry_counts_from_its_own_address() {
    use elftrace::discovery::scan_eh_frame;
    let base = 0x5000u64;
    let mut data = Vec::new();
    // CIE "zR", pointers relative to their own address, 4 bytes signed.
    data.extend_from_slice(&0x10u32.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&[1, b'z', b'R', 0, 4, 0x78, 30, 1, 0x1b, 0, 0, 0]);
    // FDE
    let id_at = data.len() as u32 + 4;
    let field = base + id_at as u64 + 4;
    data.extend_from_slice(&0x0cu32.to_le_bytes());
    data.extend_from_slice(&id_at.to_le_bytes());
    data.extend_from_slice(&(0x2000i64 - field as i64).to_le_bytes()[..4]);
    data.extend_from_slice(&0x40u32.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(scan_eh_frame(base, &data, 8), vec![(0x2000, 0x40)]);
    // Cut anywhere, it must stop, not panic.
    for end in 0..data.len() {
        let _ = scan_eh_frame(base, &data[..end], 8);
    }
}

#[test]
fn function_addresses_leave_data_symbols_out() {
    let path = format!(
        "{}/tests/fixtures/jni_sample.so",
        env!("CARGO_MANIFEST_DIR")
    );
    let ctx = ElfContext::open(&path).expect("fixture ELF should open");
    let funcs = ctx.function_addresses();
    let export = ctx
        .syms_map
        .values()
        .find(|s| s.sym.starts_with("Java_"))
        .expect("the fixture exports a JNI entry point");
    assert!(funcs.contains(&export.value), "{:#x} is code", export.value);
    let data = ctx
        .syms_map
        .values()
        .find(|s| s.sym == "natives.0")
        .expect("the JNI table symbol is in syms_map");
    assert!(
        !funcs.contains(&data.value),
        "{:#x} is the JNINativeMethod table, not a function",
        data.value
    );
}

#[test]
fn register_native_rows_take_only_jni_onload_registrations() {
    let sym = |name: &str,
               value: u64,
               jni_method: Option<&str>,
               signature: Option<&str>|
     -> elftrace::model::SymsDTO {
        elftrace::model::SymsDTO {
            sym: name.to_string(),
            value,
            size: 0,
            thumb: false,
            demangled: None,
            jni_class: None,
            jni_method: jni_method.map(str::to_string),
            json: signature.map(str::to_string),
        }
    };
    let syms = vec![
        // The shape scan_dynamic_jni records for JNINativeMethod entries.
        sym("probe [Dynamic JNI]", 0x1010, Some("probe"), Some("()V")),
        sym(
            "tick [Dynamic JNI]",
            0x1020,
            Some("tick"),
            Some("(JLjava/lang/String;)V"),
        ),
        // A Java_* export: parsed class and method, but not a registration.
        sym("Java_com_example_Foo_bar", 0x1030, Some("bar"), None),
        sym("plain_function", 0x1040, None, None),
        // A registration row that lost its signature cannot name a mapping.
        sym("nameless [Dynamic JNI]", 0x1050, Some("nameless"), None),
    ];
    let rows = elftrace::elf_parser::register_native_rows(&syms);
    assert_eq!(
        rows,
        vec![
            (0x1010u64, "probe".to_string(), "()V".to_string()),
            (
                0x1020,
                "tick".to_string(),
                "(JLjava/lang/String;)V".to_string()
            ),
        ]
    );
}

/// The table sits one pointer into its section, its 64-bit slots are filled by
/// relocations, and one entry has no valid signature.
#[test]
fn register_natives_tables_are_read_through_relocations() {
    for (name, thumb) in [
        ("natives_table.so", false),
        ("natives_table_arm32.so", true),
    ] {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        let ctx = elftrace::elf_parser::ElfContext::open(&path).unwrap();
        let mut rows: Vec<(String, String)> = ctx
            .register_natives()
            .into_iter()
            .map(|(_, method, signature)| (method, signature))
            .collect();
        rows.sort();
        let expected = [
            ("check", "()I"),
            ("decodeKey", "(I)I"),
            ("openStore", "()J"),
        ];
        assert_eq!(
            rows,
            expected.map(|(a, b)| (a.to_string(), b.to_string())),
            "{name}"
        );
        for symbol in ctx.syms_map.values().filter(|s| s.json.is_some()) {
            assert_eq!(symbol.thumb, thumb, "{name}: {}", symbol.sym);
            assert_eq!(symbol.value & 1, 0);
        }
        // An exported function keeps its symbol name, and `_1` in it is `_`.
        let exported = ctx
            .syms_map
            .values()
            .find(|s| s.sym == "Java_com_example_my_1app_Native_check")
            .expect("the export is not overwritten");
        assert_eq!(
            exported.jni_class.as_deref(),
            Some("com.example.my_app.Native")
        );
        assert_eq!(exported.jni_method.as_deref(), Some("check"));
    }
}
