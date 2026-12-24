//! A library without function names: `docs/examples/libvault.so`, the practice
//! library of `docs/ADVANCED_WALKTHROUGH.md`. The numbers here are the ones that
//! page shows, so a failure can also mean that the page is out of date.

use elftrace::decompiler::find_function_range;
use elftrace::elf_parser::ElfContext;
use elftrace::emulator::{emulate_in, Emulation, EmulationOptions, SetupCall};

const UNLOCK: u64 = 0x990;
const CODE_MATCHES: u64 = 0xb3c;
const OPEN_ENDPOINT: u64 = 0xba4;
const HASH_NAME: u64 = 0xbe0;

fn library() -> ElfContext {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/examples/libvault.so");
    ElfContext::open(path).expect("the practice library opens")
}

fn unlock(name: &str, code: &str, more: EmulationOptions) -> Emulation {
    let options = EmulationOptions {
        string_args: vec![(2, name.to_string()), (3, code.to_string())],
        ..more
    };
    emulate_in(&library(), UNLOCK, &options).expect("the run starts")
}

#[test]
fn a_registered_native_gets_its_environment() {
    for (name, code, answer) in [
        ("ada", "181fcd65", "https://vault.example/api/unlock"),
        ("ada", "00000000", "denied"),
        ("bob", "181fcd65", "denied"),
    ] {
        let run = unlock(name, code, EmulationOptions::default());
        assert!(run.returned, "{}", run.stop_reason);
        assert_eq!(run.jni.expect("an environment").table, "env");
        assert_eq!(run.return_jstring.as_deref(), Some(answer), "{name} {code}");
    }
}

#[test]
fn a_registered_native_can_be_the_setup_call() {
    // A setup call takes no Java text, so it stops at the first it asks for. It
    // asks through the environment; without one it would fault before that.
    let options = EmulationOptions {
        setup: Some(SetupCall {
            address: UNLOCK,
            ..Default::default()
        }),
        stack_string: Some("ada".to_string()),
        ..Default::default()
    };
    let run = emulate_in(&library(), HASH_NAME, &options).expect("the run starts");
    assert_eq!(run.return_value, 0x3839_0dbb);
    let note = run.setup_note.expect("a note on the setup");
    assert!(note.contains("GetStringUTFChars"), "{note}");
}

#[test]
fn only_a_native_method_gets_an_environment() {
    let options = EmulationOptions {
        stack_string: Some("ada".to_string()),
        ..Default::default()
    };
    let run = emulate_in(&library(), HASH_NAME, &options).expect("the run starts");
    assert_eq!(run.return_value, 0x3839_0dbb);
    assert!(run.jni.is_none());
    // Arguments of one's own are not moved to make room for it.
    let options = EmulationOptions {
        args: vec![0],
        ..Default::default()
    };
    let run = emulate_in(&library(), UNLOCK, &options).expect("the run starts");
    assert!(run.jni.is_none() && !run.returned);
}

#[test]
fn an_address_inside_a_nameless_function_finds_all_of_it() {
    let ctx = library();
    for (inside, start, size) in [
        (0xa08, UNLOCK, 216),
        (0xb8c, CODE_MATCHES, 104),
        (0xbdc, OPEN_ENDPOINT, 60),
        (OPEN_ENDPOINT, OPEN_ENDPOINT, 60),
    ] {
        let range = find_function_range(&ctx, inside);
        assert_eq!((range.start, range.size), (start, size), "{inside:#x}");
    }
    assert_eq!(
        find_function_range(&ctx, 0xa08).name,
        "unlock [Dynamic JNI]"
    );
    assert_eq!(find_function_range(&ctx, 0xb8c).name, "sub_00000b3c");
    // An import stub keeps its own name and size.
    let stub = find_function_range(&ctx, 0xcb0);
    assert_eq!((stub.name.as_str(), stub.size), ("strlen", 16));

    let path = elftrace::xref::path_to_offset(&ctx, 0xa08);
    assert_eq!(path.function_address, UNLOCK);
    assert_eq!(path.decision_points.len(), 2);
    let trace = elftrace::dataflow::trace_value(&ctx, 0xb88, "x8");
    assert_eq!(trace.function_address, CODE_MATCHES);
}

#[test]
fn strings_loaded_with_adr_count_as_referenced() {
    let report = elftrace::discovery::discover(&library(), u64::MAX);
    // The status file, the class (adr), "denied", and the scrambled bytes (adr),
    // which are a string to the string list but do not end like one.
    assert_eq!(
        report.string_refs,
        [
            (0x610, 0xa84),
            (0x62d, 0x948),
            (0x685, 0x9f0),
            (0x68e, 0xbac)
        ]
    );
}

#[test]
fn a_reference_names_the_function_it_is_in() {
    let mut ctx = library();
    let caller = |ctx: &ElfContext, target| {
        let refs = elftrace::xref::find_callers_to(ctx, target).unwrap();
        assert_eq!(refs.len(), 1, "{target:#x}");
        refs[0].caller_func.clone().unwrap_or_default()
    };
    assert_eq!(caller(&ctx, 0x62d), "JNI_OnLoad");
    assert_eq!(caller(&ctx, 0x685), "unlock [Dynamic JNI]");
    assert_eq!(caller(&ctx, 0x68e), "sub_00000ba4");
    ctx.discover_functions(u64::MAX);
    assert_eq!(caller(&ctx, 0x68e), "sub_00000BA4");
}
