//! A deadline or a cancel holds everywhere, and nothing takes far longer than
//! its input suggests (`tests/fixtures_src/deep_nesting.c`).

use elftrace::decompiler::{decompile_to_c_in_house, decompile_to_c_structured_in_house};
use elftrace::elf_parser::ElfContext;
use elftrace::request::{lock_unless_stopped, with_request, RequestState};
use std::time::{Duration, Instant};

fn nested() -> (ElfContext, u64) {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/deep_nesting.so"
    );
    let ctx = ElfContext::open(path).unwrap();
    let symbol = ctx.syms_map.values().find(|s| s.sym == "nested").unwrap();
    let address = symbol.value;
    (ctx, address)
}

/// 256 nested ifs took a minute and wrote a megabyte of indentation.
#[test]
fn deep_nesting_is_decompiled_quickly_and_compactly() {
    let (ctx, address) = nested();
    let started = Instant::now();
    let text = decompile_to_c_structured_in_house(&ctx, address);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(text.matches("if (").count() >= 200, "{}", text.len());
    assert!(text.len() < 700_000, "{} bytes", text.len());
    assert_eq!(
        text,
        decompile_to_c_structured_in_house(&ctx, address),
        "the same input gives the same text"
    );
}

/// A pass that was stopped half way must not pass for a listing.
#[test]
fn the_in_house_engine_stops_at_a_cancel_and_a_deadline() {
    let (ctx, address) = nested();
    let cancelled = RequestState::new("decompile");
    cancelled.cancel();
    let late = RequestState::new("decompile");
    late.set_timeout_ms(3);
    for state in [cancelled, late] {
        for decompile in [decompile_to_c_in_house, decompile_to_c_structured_in_house] {
            let text = with_request(&state, || decompile(&ctx, address));
            assert!(text.starts_with("/* Decompilation error: "), "{text}");
            assert!(text.len() < 200);
        }
    }
}

#[test]
fn a_lock_is_given_up_with_the_request() {
    let mutex = parking_lot::Mutex::new(());
    assert!(
        lock_unless_stopped(&mutex).is_some(),
        "no request, no limit"
    );
    let held = mutex.lock();
    let state = RequestState::new("decompile");
    state.set_timeout_ms(100);
    let started = Instant::now();
    with_request(&state, || assert!(lock_unless_stopped(&mutex).is_none()));
    assert!(started.elapsed() < Duration::from_secs(2));
    drop(held);
    with_request(&state, || {
        assert!(lock_unless_stopped(&mutex).is_none(), "nothing left to do")
    });
}
