//! Measure how often the native Ghidra backend answers vs the in-house
//! fallback, per file, over every defined exported function symbol in
//! `syms_map` (address 0 and size-0 data entries are skipped).
use elftrace::elf_parser::ElfContext;
use elftrace::ghidra;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 || args.len() > 3 {
        eprintln!("usage: survey <file.so> [max]");
        std::process::exit(2);
    }
    let max: usize = args
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(usize::MAX);
    let ctx = ElfContext::open(&args[1]).expect("open");
    let mut syms: Vec<_> = ctx
        .syms_map
        .values()
        .filter(|s| s.value != 0 && s.size > 0)
        .cloned()
        .collect();
    syms.sort_by_key(|s| s.value);
    syms.dedup_by(|a, b| a.value == b.value);
    syms.truncate(max);

    println!(
        "file={} defined_functions={} native_backend={}",
        args[1],
        syms.len(),
        ghidra::available()
    );

    let mut ghidra_ok = 0usize;
    let mut fallbacks: Vec<(u64, String)> = Vec::new();
    let mut first_call: Option<std::time::Duration> = None;
    for s in &syms {
        let t0 = std::time::Instant::now();
        let ok = ghidra::decompile(&ctx, s.value, &s.sym).is_some();
        if first_call.is_none() {
            first_call = Some(t0.elapsed());
        }
        if ok {
            ghidra_ok += 1;
        } else {
            fallbacks.push((s.value, s.sym.clone()));
        }
    }
    if let Some(d) = first_call {
        println!("first_call_ms={}", d.as_millis());
    }
    for (addr, name) in &fallbacks {
        eprintln!("  fallback: {:#x} {}", addr, name);
    }
    println!(
        "ghidra={} in_house={} fallback_rate={:.1}%",
        ghidra_ok,
        fallbacks.len(),
        100.0 * fallbacks.len() as f64 / syms.len().max(1) as f64
    );
}
