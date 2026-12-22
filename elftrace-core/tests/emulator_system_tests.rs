//! The system the emulated code runs on: syscalls, memory mappings, threads,
//! time and Java fields (`tests/fixtures_src/emu_system.c`), on every
//! architecture, and the instruction trace and memory diff of a run.

mod common;

use elftrace::elf_parser::ElfContext;
use elftrace::emulator::{emulate_function, syscall_name, Emulation, EmulationOptions};
use elftrace::request::{with_request, RequestState};
use std::time::{Duration, Instant};

const BUILDS: [&str; 5] = ["arm64", "arm", "thumb", "x86_64", "i686"];

fn run_with(build: &str, function: &str, options: EmulationOptions) -> Emulation {
    let ctx = ElfContext::open(&common::fixture(&format!("emu_system_{build}.so"))).unwrap();
    let symbol = ctx.syms_map.values().find(|s| s.sym == function).unwrap();
    let address = symbol.value | u64::from(symbol.thumb);
    emulate_function(&ctx.raw[..], address, &options).unwrap()
}

fn run(build: &str, function: &str) -> Emulation {
    run_with(build, function, EmulationOptions::default())
}

fn noted(run: &Emulation, text: &str) -> bool {
    run.stub_notes.iter().any(|note| note.contains(text))
}

fn returns(function: &str, expected: i32) -> Vec<Emulation> {
    BUILDS
        .iter()
        .map(|build| {
            let run = run(build, function);
            assert!(
                run.returned,
                "{build} {function}: {} {:?} {:?}",
                run.stop_reason, run.fault, run.stub_notes
            );
            assert_eq!(
                run.return_value as i32, expected,
                "{build} {function}: {:?}",
                run.stub_notes
            );
            run
        })
        .collect()
}

#[test]
fn initialisers_run_exactly_once() {
    returns("static_local", 42);
    returns("runs_once", 1);
    returns("thread_local_value", 7);
}

/// The unpacked code is part of the trace, though it is not part of the image.
#[test]
fn code_decrypted_into_new_memory_runs_and_is_traced() {
    for run in returns("unpacks_with_libc", 42) {
        assert!(noted(&run, "mmap 0x1000 bytes"), "{:?}", run.stub_notes);
        let carved = run.trace.iter().filter(|s| s.kind == "block");
        assert!(carved.map(|s| s.address).max().unwrap() > 0x10_0000);
    }
    for run in returns("unpacks_with_syscalls", 42) {
        let names: Vec<&str> = run.syscalls.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names[0].starts_with("mmap"), "{names:?}");
    }
}

#[test]
fn unmapped_memory_faults() {
    for build in BUILDS {
        let run = run(build, "use_after_unmap");
        assert!(!run.returned, "{build}");
        assert_eq!(run.fault.expect("a fault").access, "read", "{build}");
    }
}

#[test]
fn what_a_device_would_refuse_is_an_error_code() {
    // -ENOENT for a raw openat, -1 and errno for libc's open.
    for run in returns("asks_the_system", -2) {
        assert!(noted(&run, "/proc/self/maps"), "{:?}", run.stub_notes);
        assert!(noted(&run, "ENOSYS"), "{:?}", run.stub_notes);
        assert_eq!(run.syscalls.len(), 3, "{:?}", run.syscalls);
    }
    for run in returns("opens_a_file", 2) {
        assert!(noted(&run, "/proc/self/status"), "{:?}", run.stub_notes);
    }
}

#[test]
fn time_is_the_same_in_every_run() {
    returns("time_passes", 3);
}

#[test]
fn string_helpers_answer_like_libc() {
    for run in returns("strings", -0x1f) {
        assert!(run.returned);
    }
    let options = EmulationOptions {
        memory_diff: true,
        ..EmulationOptions::default()
    };
    let run = run_with("arm64", "strings", options);
    let memory = run.memory.unwrap();
    // `strcat` ran on the host: the memory hook never sees it, the diff does.
    let text = memory
        .changes
        .iter()
        .find(|change| change.region == "image")
        .unwrap();
    assert_eq!(text.after, b"end:z");
    assert_eq!(text.before, [0; 5]);
    assert!(memory.changes.iter().any(|c| c.region == "heap"));
}

#[test]
fn a_process_that_ends_itself_and_a_breakpoint_stop_the_run() {
    for build in BUILDS {
        let killed = run(build, "kills_itself");
        assert_eq!(killed.stop_reason, "aborted", "{build}");
        assert!(noted(&killed, "signal 9"), "{:?}", killed.stub_notes);
        let trapped = run(build, "breaks");
        assert!(
            trapped.stop_reason.starts_with("error: EXCEPTION"),
            "{build}: {}",
            trapped.stop_reason
        );
    }
}

#[test]
fn java_fields_keep_what_the_run_stored() {
    for build in BUILDS {
        let options = || EmulationOptions {
            object_args: vec![(1, "Sample".to_string())],
            ..EmulationOptions::default()
        };
        let fields = run_with(build, "Java_Sample_fields", options());
        assert_eq!(
            (fields.return_value as i32, fields.returned),
            (77, true),
            "{build}: {} {:?}",
            fields.stop_reason,
            fields.stub_notes
        );
        assert!(noted(&fields, "Java's default"), "{:?}", fields.stub_notes);
        if build != "i686" {
            let run = run_with(build, "Java_Sample_doubles", options());
            assert_eq!(run.return_value, 1, "{build}: {:?}", run.stub_notes);
        }
    }
}

#[test]
fn the_instruction_trace_keeps_the_end_of_the_run() {
    for build in BUILDS {
        let options = EmulationOptions {
            args: vec![50],
            instruction_trace: 16,
            ..EmulationOptions::default()
        };
        let run = run_with(build, "count_to", options);
        assert_eq!(run.return_value, 50, "{build}");
        let trace = run.instructions.unwrap();
        assert_eq!(trace.steps.len(), 16);
        assert!(trace.executed > 100, "{build}: {}", trace.executed);
        let last = trace.steps.last().unwrap();
        assert!(
            ["ret", "bx lr", "pop"]
                .iter()
                .any(|t| last.text.starts_with(t)),
            "{build}: {trace:?}"
        );
        assert!(
            trace
                .steps
                .iter()
                .any(|s| s.changed.iter().any(|(_, v)| *v == 50)),
            "{build}: the result appears in a register: {trace:?}"
        );
        assert!(
            !trace.steps.iter().any(|s| s.text.contains("undecoded")),
            "{trace:?}"
        );
    }
    assert!(run("arm64", "count_to").instructions.is_none());
}

#[test]
fn unpacked_code_shows_in_the_memory_diff() {
    let options = EmulationOptions {
        memory_diff: true,
        ..EmulationOptions::default()
    };
    let run = run_with("arm64", "unpacks_with_libc", options);
    let memory = run.memory.unwrap();
    let code = memory.changes.iter().find(|c| c.region == "mmap").unwrap();
    assert_eq!(code.after, [0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]);
    assert_eq!(memory.dropped, 0);
}

#[test]
fn a_cancel_stops_a_long_loop() {
    let state = RequestState::new("emulate_function");
    let stop = std::sync::Arc::clone(&state);
    let canceller = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        stop.cancel();
    });
    let started = Instant::now();
    let options = EmulationOptions {
        args: vec![i32::MAX as u64],
        max_instructions: 20_000_000,
        timeout_ms: 10_000,
        instruction_trace: 10,
        ..EmulationOptions::default()
    };
    let run = with_request(&state, || run_with("arm64", "count_to", options));
    canceller.join().unwrap();
    assert_eq!(run.stop_reason, "cancelled");
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn syscall_numbers_belong_to_their_architecture() {
    assert_eq!(syscall_name(183, 57), Some("close"));
    assert_eq!(syscall_name(183, 65), Some("readv"));
    assert_eq!(syscall_name(62, 0), Some("read"));
    assert_eq!(syscall_name(40, 192), Some("mmap2"));
    assert_eq!(syscall_name(3, 0), None);
    assert_eq!(syscall_name(183, 5_000), None);
}

/// The guest chooses every argument. Whatever it passes, the run ends with a
/// report: no panic, no unbounded memory, no endless loop in the host.
#[test]
fn hostile_syscall_arguments_are_answered() {
    let started = Instant::now();
    for (build, machine) in BUILDS.iter().zip([183u32, 40, 40, 62, 3]) {
        for number in (0..400).filter(|number| syscall_name(machine, *number).is_some()) {
            for extreme in [0, 1, 0xfff, 0x7fff_ffff, 0xffff_f000, u64::MAX, 1 << 63] {
                for flags in [0u64, 0x32] {
                    let options = EmulationOptions {
                        args: vec![number, extreme, extreme, 7, flags, extreme, extreme, 3],
                        ..EmulationOptions::default()
                    };
                    let run = run_with(build, "any_syscall", options);
                    assert!(!run.stop_reason.is_empty());
                }
            }
        }
    }
    assert!(started.elapsed() < Duration::from_secs(60));
}

#[test]
fn fixed_mappings_have_a_limit() {
    // 3 times 48 MiB at an address of the guest's choice.
    let options = EmulationOptions {
        args: vec![222, 0x3_0000_0000, 48 << 20, 3, 0x32, 0, 0, 3],
        timeout_ms: 10_000,
        ..EmulationOptions::default()
    };
    let run = run_with("arm64", "any_syscall", options);
    assert_eq!(run.return_value as i32, -12, "{:?}", run.stub_notes);
    assert!(noted(&run, "reached their limit"));

    // Over the image and past its end: both parts read as zero afterwards.
    let options = EmulationOptions {
        args: vec![222, 0x2_0000_0000, 0x40_0000, 3, 0x32, 0, 0, 1],
        memory_diff: true,
        output_from: Some((0x2_0000_0000, 16)),
        ..EmulationOptions::default()
    };
    let run = run_with("arm64", "any_syscall", options);
    assert_eq!(run.output.as_deref(), Some(&[0u8; 16][..]));
}
