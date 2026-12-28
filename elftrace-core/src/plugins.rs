use crate::disasm::disassemble;
use crate::elf_parser::ElfContext;
use crate::patcher::{apply_quick_patch, assemble_and_patch, PatchResult, QuickPatchType};
use crate::xref::find_callers_to;
use rhai::{Array, Dynamic, Engine, EvalAltResult, Map};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginPatch {
    pub mode: String, // "asm", "hex", "quick"
    pub value: String,
    #[serde(default)]
    pub offset: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginRule {
    pub name: String,
    #[serde(rename = "type")]
    pub rule_type: String, // "byte_pattern", "symbol", "string"
    pub pattern: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default = "default_match_mode")]
    pub match_mode: String,
    #[serde(default)]
    pub patch: Option<PluginPatch>,
}

fn default_match_mode() -> String {
    "contains".to_string()
}

fn default_severity() -> String {
    "INFO".to_string()
}

fn default_version() -> String {
    "1.0".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub arch: Vec<String>,
    #[serde(default)]
    pub rules: Vec<PluginRule>,
    #[serde(default)]
    pub script: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginFinding {
    pub rule_name: String,
    pub rule_type: String,
    pub address: u64,
    pub offset: u64,
    pub matched_value: String,
    pub severity: String,
    pub description: String,
    pub symbol_name: Option<String>,
    pub patch: Option<PluginPatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginReport {
    pub plugin_id: String,
    pub plugin_name: String,
    pub total_findings: usize,
    pub findings: Vec<PluginFinding>,
    pub error: Option<String>,
    /// True when one or more rules hit MAX_MATCHES_PER_RULE and results were
    /// silently capped. The UI uses this to show "showing first N".
    #[serde(default)]
    pub truncated: bool,
}

const MAX_MATCHES_PER_RULE: usize = 64;

/// How often one script may read the whole file. The operation limit counts a
/// call that scans 200 MB as one operation, so scans have a budget of their own.
const MAX_FILE_SCANS: u64 = 64;

type HostResult<T> = Result<T, Box<EvalAltResult>>;

/// What a script may still scan, in bytes.
struct ScanBudget(AtomicU64);

impl ScanBudget {
    /// Account for `bytes`; an error stops the script.
    fn spend(&self, bytes: usize) -> HostResult<()> {
        crate::request::check()?;
        // One script, one thread: load and store need not be one step.
        match self.0.load(Ordering::Relaxed).checked_sub(bytes as u64) {
            Some(left) => {
                self.0.store(left, Ordering::Relaxed);
                Ok(())
            }
            None => Err(format!(
                "scan budget exhausted: a script may read the whole file {MAX_FILE_SCANS} times \
                 (find_bytes, find_strings, find_jni_methods, get_xrefs, callers and entropy_of \
                 count)"
            )
            .into()),
        }
    }
}

/// File offsets where `pattern` matches, without overlaps and at most
/// [`MAX_MATCHES_PER_RULE`], and how many bytes were looked at. Ends early once
/// the request is stopped; the caller reports that.
fn scan_pattern(raw: &[u8], pattern: &[Option<u8>]) -> (Vec<usize>, usize) {
    let mut found = Vec::new();
    let mut at = 0;
    let mut next_check = 0;
    while !pattern.is_empty() && at + pattern.len() <= raw.len() {
        if found.len() >= MAX_MATCHES_PER_RULE {
            break;
        }
        if at >= next_check {
            if crate::request::stopped() {
                break;
            }
            next_check = at + (1 << 20);
        }
        let hit = pattern
            .iter()
            .zip(&raw[at..])
            .all(|(want, have)| want.is_none_or(|want| want == *have));
        if hit {
            found.push(at);
            at += pattern.len();
        } else {
            at += 1;
        }
    }
    (found, at)
}

/// What is wrong with a manifest before it ever runs: everything that would
/// stop a rule or the script from doing what its author meant.
pub fn check_manifest(manifest: &PluginManifest) -> Vec<String> {
    let mut problems = Vec::new();
    if manifest.id.trim().is_empty() {
        problems.push("id is empty".to_string());
    }
    if manifest.name.trim().is_empty() {
        problems.push("name is empty".to_string());
    }
    let script = manifest.script.as_deref().filter(|s| !s.trim().is_empty());
    if manifest.rules.is_empty() && script.is_none() {
        problems.push("plugin has neither rules nor a script".to_string());
    }
    for arch in &manifest.arch {
        if !["aarch64", "arm", "x86_64", "x86", "all"]
            .iter()
            .any(|known| arch.eq_ignore_ascii_case(known))
        {
            problems.push(format!(
                "unknown arch '{arch}' (expected aarch64|arm|x86_64|x86|all)"
            ));
        }
    }
    for rule in &manifest.rules {
        if rule.pattern.trim().is_empty() {
            problems.push(format!("Rule '{}' has an empty pattern", rule.name));
            continue;
        }
        match rule.rule_type.to_lowercase().as_str() {
            "byte_pattern" | "bytes" => {
                if let Err(error) = parse_ida_pattern(&rule.pattern) {
                    problems.push(format!("Rule '{}': {error}", rule.name));
                }
            }
            "symbol" | "sym" | "string" | "str" => {
                let mode = rule.match_mode.to_lowercase();
                if !matches!(mode.as_str(), "contains" | "exact" | "word_boundary") {
                    problems.push(format!(
                        "Rule '{}' has invalid match_mode '{}' (expected contains|exact|word_boundary)",
                        rule.name, rule.match_mode
                    ));
                }
            }
            other => problems.push(format!(
                "Rule '{}' has unknown type '{other}' (expected byte_pattern|symbol|string)",
                rule.name
            )),
        }
    }
    if let Some(script) = script {
        // Parsed with the limits it runs under; nothing is executed.
        let mut engine = Engine::new();
        engine.set_max_expr_depths(64, 32);
        if let Err(error) = engine.compile(script) {
            problems.push(format!("script does not parse: {error}"));
        }
    }
    problems
}

#[inline(never)]
pub fn run_plugin_json(ctx: &ElfContext, plugin_json: &str) -> String {
    let report = run_plugin(ctx, plugin_json);
    serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
}

#[inline(never)]
pub fn run_plugin(ctx: &ElfContext, plugin_json: &str) -> PluginReport {
    let manifest: PluginManifest = match serde_json::from_str(plugin_json) {
        Ok(m) => m,
        Err(e) => {
            return PluginReport {
                plugin_id: String::new(),
                plugin_name: "Invalid Plugin".to_string(),
                total_findings: 0,
                findings: Vec::new(),
                error: Some(format!("JSON parse error: {}", e)),
                truncated: false,
            };
        }
    };

    // Validate match_mode early: unknown values used to silently fall back to
    // "contains" inside rule_matches(), masking plugin authoring mistakes.
    for rule in &manifest.rules {
        let rt = rule.rule_type.to_lowercase();
        if rt == "string" || rt == "str" || rt == "symbol" || rt == "sym" {
            let mm = rule.match_mode.to_lowercase();
            if mm != "contains" && mm != "exact" && mm != "word_boundary" {
                return PluginReport {
                    plugin_id: manifest.id,
                    plugin_name: manifest.name,
                    total_findings: 0,
                    findings: Vec::new(),
                    error: Some(format!(
                        "Rule '{}' has invalid match_mode '{}' (expected contains|exact|word_boundary)",
                        rule.name, rule.match_mode
                    )),
                    truncated: false,
                };
            }
        }
    }

    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(0);
    let arch_name = match e_machine {
        183 => "aarch64",
        40 => "arm",
        62 => "x86_64",
        3 => "x86",
        _ => "unknown",
    };

    if !manifest.arch.is_empty()
        && !manifest
            .arch
            .iter()
            .any(|a| a.eq_ignore_ascii_case(arch_name) || a.eq_ignore_ascii_case("all"))
    {
        return PluginReport {
            plugin_id: manifest.id,
            plugin_name: manifest.name,
            total_findings: 0,
            findings: Vec::new(),
            error: Some(format!(
                "Plugin targets {:?}, but loaded binary is {}",
                manifest.arch, arch_name
            )),
            truncated: false,
        };
    }

    let mut findings = Vec::new();
    // Mistakes in single rules. The others still run, so the reply holds both.
    let mut problems: Vec<String> = Vec::new();
    let mut cached_strings: Option<Vec<crate::model::SDataItem>> = None;
    // Shared truncation flag: set by rule loops that hit MAX_MATCHES_PER_RULE
    // and by the Rhai report()/report_patch() 256-cap. Surfaced in PluginReport
    // so the UI can render "showing first N" instead of silently dropping.
    let truncated_flag = Arc::new(AtomicBool::new(false));

    for rule in &manifest.rules {
        if let Err(stopped) = crate::request::check() {
            problems.push(stopped);
            break;
        }
        if rule.pattern.trim().is_empty() {
            problems.push(format!("Rule '{}' has an empty pattern", rule.name));
            continue;
        }
        match rule.rule_type.to_lowercase().as_str() {
            "byte_pattern" | "bytes" => {
                let pattern = match parse_ida_pattern(&rule.pattern) {
                    Ok(pattern) => pattern,
                    Err(error) => {
                        problems.push(format!("Rule '{}': {error}", rule.name));
                        continue;
                    }
                };
                let (found, _) = scan_pattern(&ctx.raw, &pattern);
                if found.len() >= MAX_MATCHES_PER_RULE {
                    truncated_flag.store(true, Ordering::Relaxed);
                }
                for at in found {
                    let vaddr = ctx.offset_to_vaddr(at as u64).unwrap_or(at as u64);
                    let preview: String = ctx.raw[at..at + pattern.len().min(16)]
                        .iter()
                        .map(|b| format!("{:02X}", b))
                        .collect::<Vec<_>>()
                        .join(" ");
                    findings.push(PluginFinding {
                        rule_name: rule.name.clone(),
                        rule_type: rule.rule_type.clone(),
                        address: vaddr,
                        offset: at as u64,
                        matched_value: preview,
                        severity: rule.severity.clone(),
                        description: rule.description.clone(),
                        symbol_name: find_enclosing_symbol(ctx, vaddr),
                        patch: rule.patch.clone(),
                    });
                }
            }
            "symbol" | "sym" => {
                if !rule.pattern.is_empty() {
                    let mut count = 0;
                    for (&addr, sym) in &ctx.syms_map {
                        if count >= MAX_MATCHES_PER_RULE {
                            truncated_flag.store(true, Ordering::Relaxed);
                            break;
                        }
                        let display = sym.demangled.as_deref().unwrap_or(sym.sym.as_str());
                        if display.starts_with("typeinfo ") || display.starts_with("vtable ") {
                            continue;
                        }
                        if rule_matches(
                            sym.sym.as_str(),
                            &rule.pattern,
                            rule.case_sensitive,
                            &rule.match_mode,
                        ) || rule_matches(
                            display,
                            &rule.pattern,
                            rule.case_sensitive,
                            &rule.match_mode,
                        ) {
                            let file_off = ctx.vaddr_to_offset(addr).unwrap_or(0);
                            findings.push(PluginFinding {
                                rule_name: rule.name.clone(),
                                rule_type: rule.rule_type.clone(),
                                address: addr,
                                offset: file_off,
                                matched_value: display.to_string(),
                                severity: rule.severity.clone(),
                                description: rule.description.clone(),
                                symbol_name: Some(display.to_string()),
                                patch: rule.patch.clone(),
                            });
                            count += 1;
                        }
                    }
                }
            }
            "string" | "str" => {
                if !rule.pattern.is_empty() {
                    if cached_strings.is_none() {
                        cached_strings = ctx.extract_strings().ok().map(|s| s.data);
                    }
                    if let Some(ref strings) = cached_strings {
                        let mut count = 0;
                        for item in strings {
                            if count >= MAX_MATCHES_PER_RULE {
                                truncated_flag.store(true, Ordering::Relaxed);
                                break;
                            }
                            let hit = rule_matches(
                                &item.string,
                                &rule.pattern,
                                rule.case_sensitive,
                                &rule.match_mode,
                            );
                            if hit {
                                findings.push(PluginFinding {
                                    rule_name: rule.name.clone(),
                                    rule_type: rule.rule_type.clone(),
                                    address: item.vaddr,
                                    offset: item.paddr,
                                    matched_value: item.string.clone(),
                                    severity: rule.severity.clone(),
                                    description: rule.description.clone(),
                                    symbol_name: None,
                                    patch: rule.patch.clone(),
                                });
                                count += 1;
                            }
                        }
                    }
                }
            }
            other => problems.push(format!(
                "Rule '{}' has unknown type '{other}' (expected byte_pattern|symbol|string)",
                rule.name
            )),
        }
    }

    if let Some(ref script_src) = manifest.script {
        if !script_src.trim().is_empty() && !crate::request::stopped() {
            let (mut found, error) =
                execute_rhai_script(ctx, arch_name, script_src, &truncated_flag);
            findings.append(&mut found);
            problems.extend(error);
        }
    }

    // Deduplicate findings produced by overlapping rules within this plugin.
    // Key is (address, rule_name) so distinct rules at the same address are kept.
    {
        use std::collections::HashSet;
        let mut seen: HashSet<(u64, String)> = HashSet::new();
        findings.retain(|f| seen.insert((f.address, f.rule_name.clone())));
    }

    let total = findings.len();
    let truncated = truncated_flag.load(Ordering::Relaxed);
    PluginReport {
        plugin_id: manifest.id,
        plugin_name: manifest.name,
        total_findings: total,
        findings,
        error: (!problems.is_empty()).then(|| problems.join("; ")),
        truncated,
    }
}

/// What the script reported, also when it failed later on, and why it failed.
#[inline(never)]
fn execute_rhai_script(
    ctx: &ElfContext,
    arch_name: &str,
    script_src: &str,
    truncated_flag: &Arc<AtomicBool>,
) -> (Vec<PluginFinding>, Option<String>) {
    let mut engine = Engine::new();
    // Bound total work and recursion so a pathological or malicious plugin script
    // cannot hang or stack-overflow the single native thread (DoS).
    engine.set_max_operations(200_000);
    engine.set_max_expr_depths(64, 32);
    engine.set_max_call_levels(64);
    // Bound string/array growth too: the op budget alone still allows a script
    // to build huge arrays/strings within few operations and DoS the native thread.
    engine.set_max_string_size(64 * 1024);
    engine.set_max_array_size(4_096);
    engine.set_max_map_size(4_096);
    // Stop a script whose MCP request was cancelled or timed out. The callback
    // runs on the script's own thread, where the request is current.
    let request = crate::request::current();
    engine.on_progress(move |_ops| match &request {
        Some(state) if state.is_cancelled() || state.timed_out() => {
            Some(Dynamic::from(crate::request::CANCELLED))
        }
        _ => None,
    });

    let arch_owned = arch_name.to_string();
    engine.register_fn("arch", move || -> String { arch_owned.clone() });
    engine.register_fn("hex", |val: i64| -> String {
        format!("0x{:x}", val as u64)
    });
    engine.register_fn("parse_addr", |s: &str| -> i64 {
        for part in s.split(',') {
            let t = part
                .trim()
                .trim_end_matches(']')
                .trim()
                .trim_start_matches('#');
            if let Some(hex_str) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                if let Ok(v) = u64::from_str_radix(hex_str, 16) {
                    return v as i64;
                }
            } else if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(v) = t.parse::<u64>() {
                    return v as i64;
                }
            }
        }
        -1
    });

    // Safety: `ctx` outlives `engine` within this synchronous function call.
    let ctx_ptr = ctx as *const ElfContext as usize;
    let budget = Arc::new(ScanBudget(AtomicU64::new(
        (ctx.raw.len() as u64).saturating_mul(MAX_FILE_SCANS),
    )));

    let scans = Arc::clone(&budget);
    engine.register_fn("find_bytes", move |pattern: &str| -> HostResult<Array> {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        let pattern = parse_ida_pattern(pattern)?;
        if pattern.is_empty() {
            return Err("find_bytes: the pattern is empty".into());
        }
        let (found, looked_at) = scan_pattern(&ctx_ref.raw, &pattern);
        scans.spend(looked_at)?;
        Ok(found
            .into_iter()
            .map(|at| {
                let vaddr = ctx_ref.offset_to_vaddr(at as u64).unwrap_or(at as u64);
                Dynamic::from(vaddr as i64)
            })
            .collect())
    });

    engine.register_fn("find_symbols", move |needle: &str| -> Array {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        let q = needle.to_lowercase();
        let mut out = Array::new();
        if q.is_empty() {
            return out;
        }
        for (&addr, sym) in &ctx_ref.syms_map {
            if out.len() >= MAX_MATCHES_PER_RULE {
                break;
            }
            let display = sym.demangled.as_deref().unwrap_or(sym.sym.as_str());
            if sym.sym.to_lowercase().contains(&q) || display.to_lowercase().contains(&q) {
                let mut m = Map::new();
                m.insert("address".into(), Dynamic::from(addr as i64));
                m.insert("name".into(), Dynamic::from(display.to_string()));
                m.insert("size".into(), Dynamic::from(sym.size as i64));
                out.push(Dynamic::from(m));
            }
        }
        out
    });

    // Extracted by the first call and kept: the text is the same every time.
    let strings: std::sync::OnceLock<Vec<crate::model::SDataItem>> = std::sync::OnceLock::new();
    let scans = Arc::clone(&budget);
    engine.register_fn("find_strings", move |needle: &str| -> HostResult<Array> {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        let q = needle.to_lowercase();
        let mut out = Array::new();
        if q.is_empty() {
            return Ok(out);
        }
        scans.spend(ctx_ref.raw.len())?;
        let strings = strings.get_or_init(|| {
            ctx_ref
                .extract_strings()
                .map(|s| s.data)
                .unwrap_or_default()
        });
        for item in strings {
            if out.len() >= MAX_MATCHES_PER_RULE {
                break;
            }
            if item.string.to_lowercase().contains(&q) {
                let mut m = Map::new();
                m.insert("address".into(), Dynamic::from(item.vaddr as i64));
                m.insert("offset".into(), Dynamic::from(item.paddr as i64));
                m.insert("value".into(), Dynamic::from(item.string.clone()));
                out.push(Dynamic::from(m));
            }
        }
        Ok(out)
    });

    let scans = Arc::clone(&budget);
    engine.register_fn("get_xrefs", move |addr: i64| -> HostResult<Array> {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        scans.spend(ctx_ref.raw.len())?;
        let refs = find_callers_to(ctx_ref, addr as u64)?;
        let mut out = Array::new();
        for r in refs.into_iter().take(MAX_MATCHES_PER_RULE) {
            let mut m = Map::new();
            m.insert("from".into(), Dynamic::from(r.from_address as i64));
            m.insert("kind".into(), Dynamic::from(r.kind));
            m.insert("instruction".into(), Dynamic::from(r.instruction));
            m.insert(
                "caller".into(),
                Dynamic::from(r.caller_func.unwrap_or_default()),
            );
            out.push(Dynamic::from(m));
        }
        Ok(out)
    });

    engine.register_fn("disasm", move |addr: i64, size: i64| -> Array {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        let mut out = Array::new();
        let vaddr = addr as u64;
        let sz = (size.clamp(4, 1024)) as u64;
        if let Some(off) = ctx_ref.vaddr_to_offset(vaddr) {
            let off = off as usize;
            if off < ctx_ref.raw.len() {
                let e_machine = ctx_ref.get_info().map(|i| i.e_machine).unwrap_or(183);
                let is_thumb = if e_machine == 40 {
                    (vaddr & 1) != 0 || crate::decompiler::find_function_range(ctx_ref, vaddr).thumb
                } else {
                    false
                };
                let clean_vaddr = if e_machine == 40 { vaddr & !1 } else { vaddr };
                if let Ok(code) =
                    disassemble(&ctx_ref.raw[off..], clean_vaddr, sz, e_machine, is_thumb)
                {
                    for ins in code.data {
                        let mut m = Map::new();
                        m.insert("address".into(), Dynamic::from(ins.address as i64));
                        m.insert("mnemonic".into(), Dynamic::from(ins.mnemonic));
                        m.insert("op_str".into(), Dynamic::from(ins.op_str));
                        m.insert("thumb".into(), Dynamic::from(is_thumb));
                        out.push(Dynamic::from(m));
                    }
                }
            }
        }
        out
    });

    let scans = Arc::clone(&budget);
    engine.register_fn("find_jni_methods", move || -> HostResult<Array> {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        scans.spend(ctx_ref.raw.len())?;
        Ok(scan_jni_native_methods(ctx_ref))
    });

    engine.register_fn("read_u32", move |addr: i64| -> i64 {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        if let Some(off) = ctx_ref.vaddr_to_offset(addr as u64) {
            let off = off as usize;
            if off + 4 <= ctx_ref.raw.len() {
                let val = u32::from_le_bytes(ctx_ref.raw[off..off + 4].try_into().unwrap());
                return val as i64;
            }
        }
        -1
    });

    // 64-bit load. Rhai's i64 can hold the full value; a value that would
    // overflow the signed range is returned as the wrapped i64 (bit-identical),
    // so plugin bit-twiddling on masks remains correct.
    engine.register_fn("read_u64", move |addr: i64| -> i64 {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        if let Some(off) = ctx_ref.vaddr_to_offset(addr as u64) {
            let off = off as usize;
            if off + 8 <= ctx_ref.raw.len() {
                return u64::from_le_bytes(ctx_ref.raw[off..off + 8].try_into().unwrap()) as i64;
            }
        }
        -1
    });

    // Read a NUL-terminated C string at a virtual address. Bounded to 4 KiB so
    // a missing terminator cannot scan the whole file. Returns "" when the
    // address is unmapped. Ideal for recovering format strings / paths that a
    // `string` rule can't reach because they are built in code, not .rodata.
    engine.register_fn("read_cstr", move |addr: i64| -> String {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        ctx_ref.read_string_at(addr as u64, 4096)
    });

    // Name of the section containing a virtual address (e.g. ".text").
    // Returns "" when unmapped. Lets scripts skip findings in .eh_frame,
    // .rodata, etc.
    engine.register_fn("section_of", move |addr: i64| -> String {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        ctx_ref
            .get_section_name_for_vaddr(addr as u64)
            .unwrap_or_default()
    });

    // Symbol name whose range encloses the address, or "" if none.
    // O(log n) via the shared sorted symbol index.
    engine.register_fn("symbol_at", move |addr: i64| -> String {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        ctx_ref.enclosing_symbol(addr as u64).unwrap_or_default()
    });

    // One byte, or -1 when the address maps to no file byte.
    engine.register_fn("read_u8", move |addr: i64| -> i64 {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        match ctx_ref.vaddr_to_offset(addr as u64) {
            Some(off) if (off as usize) < ctx_ref.raw.len() => ctx_ref.raw[off as usize] as i64,
            _ => -1,
        }
    });

    // Up to 4096 bytes as an array of ints; shorter when the range leaves the
    // mapped file, empty when `addr` is unmapped.
    engine.register_fn("read_bytes", move |addr: i64, len: i64| -> Array {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        let len = len.clamp(0, 4096) as usize;
        let mut out = Array::new();
        if let Some(off) = ctx_ref.vaddr_to_offset(addr as u64) {
            let off = off as usize;
            let end = off.saturating_add(len).min(ctx_ref.raw.len());
            if off < end {
                for &byte in &ctx_ref.raw[off..end] {
                    out.push(Dynamic::from(byte as i64));
                }
            }
        }
        out
    });

    // The function containing an address: #{name, start, size}, or an empty
    // map when no function covers it.
    engine.register_fn("function_at", move |addr: i64| -> Map {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        let range = crate::decompiler::find_function_range(ctx_ref, addr as u64);
        let mut m = Map::new();
        if range.size > 0
            && (addr as u64) >= range.start
            && (addr as u64) < range.start.saturating_add(range.size)
        {
            m.insert("name".into(), Dynamic::from(range.name));
            m.insert("start".into(), Dynamic::from(range.start as i64));
            m.insert("size".into(), Dynamic::from(range.size as i64));
        }
        m
    });

    // Distinct functions that reference `addr`, in address order:
    // [#{name, start}]. get_xrefs gives the individual instructions.
    let scans = Arc::clone(&budget);
    engine.register_fn("callers", move |addr: i64| -> HostResult<Array> {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        scans.spend(ctx_ref.raw.len())?;
        let mut seen = std::collections::BTreeMap::new();
        for r in find_callers_to(ctx_ref, addr as u64)? {
            let range = crate::decompiler::find_function_range(ctx_ref, r.from_address);
            if range.size > 0 {
                seen.entry(range.start).or_insert(range.name);
            }
            if seen.len() >= MAX_MATCHES_PER_RULE {
                break;
            }
        }
        Ok(seen
            .into_iter()
            .map(|(start, name)| {
                let mut m = Map::new();
                m.insert("name".into(), Dynamic::from(name));
                m.insert("start".into(), Dynamic::from(start as i64));
                Dynamic::from(m)
            })
            .collect())
    });

    // Run a function in the emulator with integer arguments:
    // #{returned, stop_reason, return_value, return_string, strings}. Bounded
    // to 200,000 instructions / 2 s per call and 16 calls per script, so a
    // plugin can decode a string with the binary's own routine without
    // turning a scan into a long emulation session.
    let emulations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    engine.register_fn("emulate", move |addr: i64, args: Array| -> Map {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        let mut m = Map::new();
        if emulations.fetch_add(1, Ordering::Relaxed) >= 16 {
            m.insert("returned".into(), Dynamic::from(false));
            m.insert(
                "stop_reason".into(),
                Dynamic::from("emulation budget exhausted (16 per script)".to_string()),
            );
            return m;
        }
        let opts = crate::emulator::EmulationOptions {
            args: args
                .iter()
                .filter_map(|a| a.as_int().ok())
                .take(8)
                .map(|a| a as u64)
                .collect(),
            max_instructions: 200_000,
            timeout_ms: 2_000,
            capture_writes: true,
            ..Default::default()
        };
        match crate::emulator::emulate_in(ctx_ref, addr as u64, &opts) {
            Ok(run) => {
                m.insert("returned".into(), Dynamic::from(run.returned));
                m.insert("stop_reason".into(), Dynamic::from(run.stop_reason));
                m.insert(
                    "return_value".into(),
                    Dynamic::from(run.return_value as i64),
                );
                m.insert(
                    "return_string".into(),
                    Dynamic::from(run.return_string.unwrap_or_default()),
                );
                let strings: Array = run
                    .strings
                    .into_iter()
                    .take(64)
                    .map(Dynamic::from)
                    .collect();
                m.insert("strings".into(), Dynamic::from(strings));
            }
            Err(e) => {
                m.insert("returned".into(), Dynamic::from(false));
                m.insert("stop_reason".into(), Dynamic::from(format!("error: {e}")));
            }
        }
        m
    });

    // True when the address maps to an executable segment. Lets scripts avoid
    // reporting data as a callable target.
    engine.register_fn("is_executable", move |addr: i64| -> bool {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        ctx_ref.is_executable_address(addr as u64)
    });

    // Shannon entropy (0.0..=8.0) of the section containing the address.
    // Reuses the same section-entropy report as the Entropy tab so plugin
    // verdicts match it exactly. -1.0 when the address is unmapped or the
    // section is not present in the report.
    let scans = Arc::clone(&budget);
    engine.register_fn("entropy_of", move |addr: i64| -> HostResult<f64> {
        let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
        scans.spend(ctx_ref.raw.len())?;
        let section = match ctx_ref.get_section_name_for_vaddr(addr as u64) {
            Some(s) => s,
            None => return Ok(-1.0),
        };
        let report = crate::scanner::calculate_entropy_report(ctx_ref);
        Ok(report
            .sections
            .iter()
            .find(|s| s.name == section)
            .map(|s| s.entropy)
            .unwrap_or(-1.0))
    });

    let collected: Arc<Mutex<Vec<PluginFinding>>> = Arc::new(Mutex::new(Vec::new()));

    let c1 = Arc::clone(&collected);
    let tf1 = Arc::clone(truncated_flag);
    engine.register_fn(
        "report",
        move |rule_name: &str, addr: i64, severity: &str, desc: &str| {
            let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
            let vaddr = addr as u64;
            let offset = ctx_ref.vaddr_to_offset(vaddr).unwrap_or(0);
            let sym_name = find_enclosing_symbol(ctx_ref, vaddr);
            if let Ok(mut list) = c1.lock() {
                if list.len() < 256 {
                    list.push(PluginFinding {
                        rule_name: rule_name.to_string(),
                        rule_type: "rhai".to_string(),
                        address: vaddr,
                        offset,
                        matched_value: format!("0x{:x}", vaddr),
                        severity: severity.to_string(),
                        description: desc.to_string(),
                        symbol_name: sym_name,
                        patch: None,
                    });
                } else {
                    tf1.store(true, Ordering::Relaxed);
                }
            }
        },
    );

    let c2 = Arc::clone(&collected);
    let tf2 = Arc::clone(truncated_flag);
    engine.register_fn(
        "report_patch",
        move |rule_name: &str, addr: i64, severity: &str, desc: &str, mode: &str, value: &str| {
            // Scripts call this with 6 args (no explicit patch offset). The
            // patch is applied at the reported address, so offset defaults to 0.
            let patch_offset: i64 = 0;
            let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
            let vaddr = addr as u64;
            let file_offset = ctx_ref.vaddr_to_offset(vaddr).unwrap_or(0);
            let sym_name = find_enclosing_symbol(ctx_ref, vaddr);
            if let Ok(mut list) = c2.lock() {
                if list.len() < 256 {
                    list.push(PluginFinding {
                        rule_name: rule_name.to_string(),
                        rule_type: "rhai".to_string(),
                        address: vaddr,
                        offset: file_offset,
                        matched_value: format!("0x{:x}", vaddr),
                        severity: severity.to_string(),
                        description: desc.to_string(),
                        symbol_name: sym_name,
                        patch: Some(PluginPatch {
                            mode: mode.to_string(),
                            value: value.to_string(),
                            offset: patch_offset,
                        }),
                    });
                } else {
                    tf2.store(true, Ordering::Relaxed);
                }
            }
        },
    );

    // 7-argument overload (with explicit patch offset), used by some built-in
    // scripts (e.g. Direct Syscall Tracer). Rhai dispatches report_patch by
    // arity, so both the 6-arg and 7-arg forms must be registered.
    let c3 = Arc::clone(&collected);
    let tf3 = Arc::clone(truncated_flag);
    engine.register_fn(
        "report_patch",
        move |rule_name: &str,
              addr: i64,
              severity: &str,
              desc: &str,
              mode: &str,
              value: &str,
              patch_offset: i64| {
            let ctx_ref = unsafe { &*(ctx_ptr as *const ElfContext) };
            let vaddr = addr as u64;
            let file_offset = ctx_ref.vaddr_to_offset(vaddr).unwrap_or(0);
            let sym_name = find_enclosing_symbol(ctx_ref, vaddr);
            if let Ok(mut list) = c3.lock() {
                if list.len() < 256 {
                    list.push(PluginFinding {
                        rule_name: rule_name.to_string(),
                        rule_type: "rhai".to_string(),
                        address: vaddr,
                        offset: file_offset,
                        matched_value: format!("0x{:x}", vaddr),
                        severity: severity.to_string(),
                        description: desc.to_string(),
                        symbol_name: sym_name,
                        patch: Some(PluginPatch {
                            mode: mode.to_string(),
                            value: value.to_string(),
                            offset: patch_offset,
                        }),
                    });
                } else {
                    tf3.store(true, Ordering::Relaxed);
                }
            }
        },
    );

    let error = engine
        .run(script_src)
        .err()
        .map(|e| format!("Rhai script error: {}", e));
    let out = collected.lock().map(|g| g.clone()).unwrap_or_default();
    (out, error)
}

#[inline(never)]
pub fn apply_plugin_patch(
    ctx: &mut ElfContext,
    address: u64,
    mode: &str,
    value: &str,
) -> PatchResult {
    match mode.to_lowercase().as_str() {
        "quick" => {
            let ptype = match value.trim().to_lowercase().as_str() {
                "nop" => QuickPatchType::Nop,
                "ret_true" | "return_true" | "true" => QuickPatchType::ReturnTrue,
                "ret_false" | "return_false" | "false" => QuickPatchType::ReturnFalse,
                "ret_void" | "return_void" | "void" => QuickPatchType::ReturnVoid,
                _ => {
                    return PatchResult {
                        address,
                        original_bytes: vec![],
                        patched_bytes: vec![],
                        patch_type: format!("Plugin Quick: {}", value),
                        success: false,
                        error: Some(format!("Unknown quick patch type: {}", value)),
                    };
                }
            };
            let is_thumb = crate::patcher::is_thumb_at(ctx, address);
            apply_quick_patch(ctx, ctx.code_address(address), ptype, is_thumb)
        }
        "asm" | "hex" => {
            let mut result = assemble_and_patch(ctx, address, value);
            if result.success {
                result.patch_type = format!("Plugin ({}): {}", mode, value.trim());
            }
            result
        }
        _ => PatchResult {
            address,
            original_bytes: vec![],
            patched_bytes: vec![],
            patch_type: format!("Plugin: {}", mode),
            success: false,
            error: Some(format!("Unsupported patch mode: {}", mode)),
        },
    }
}

/// Returns true if `haystack` matches `needle` according to the rule's match mode.
/// `match_mode` may be "contains" (default), "exact", or "word_boundary".
/// When `case_sensitive` is false, comparison is done on lowercased strings.
fn rule_matches(haystack: &str, needle: &str, case_sensitive: bool, match_mode: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    if case_sensitive {
        match match_mode.to_lowercase().as_str() {
            "exact" => haystack == needle,
            "word_boundary" => word_boundary_contains(haystack, needle),
            _ => haystack.contains(needle),
        }
    } else {
        let h = haystack.to_lowercase();
        let n = needle.to_lowercase();
        match match_mode.to_lowercase().as_str() {
            "exact" => h == n,
            "word_boundary" => word_boundary_contains(&h, &n),
            _ => h.contains(&n),
        }
    }
}

/// Case-sensitive word-boundary containment: `needle` must not be immediately
/// preceded or followed by an alphanumeric character (`[A-Za-z0-9]`).
/// Underscore is treated as a boundary, so a rule for `connect` matches the
/// C-style wrapper/call site `posix_connect`, while still rejecting the
/// embedded substrings `disconnect` / `reconnect` / `connectivity`.
///
/// Pinned by the `plugins::tests::word_boundary_*` unit tests in this file.
fn word_boundary_contains(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric();
    let h_bytes = haystack.as_bytes();
    let n_bytes = needle.as_bytes();
    // Scan every byte position: overlapping candidates ("aa" in "aaa") must
    // not be skipped, and multi-byte UTF-8 neighbors are handled for free —
    // non-ASCII bytes (>= 0x80) are never `is_ascii_alphanumeric`, so they
    // always count as boundaries.
    let mut abs = 0usize;
    while abs + n_bytes.len() <= h_bytes.len() {
        let before_ok = abs == 0 || !is_word(h_bytes[abs - 1]);
        let end = abs + n_bytes.len();
        let after_ok = end >= h_bytes.len() || !is_word(h_bytes[end]);
        if before_ok && after_ok && &h_bytes[abs..end] == n_bytes {
            return true;
        }
        abs += 1;
    }
    false
}

fn parse_ida_pattern(pattern: &str) -> Result<Vec<Option<u8>>, String> {
    let mut out = Vec::new();
    for token in pattern.split_whitespace() {
        if token == "?" || token == "??" {
            out.push(None);
        } else {
            let b = u8::from_str_radix(token, 16)
                .map_err(|_| format!("Invalid hex byte in pattern: {}", token))?;
            out.push(Some(b));
        }
    }
    Ok(out)
}

fn scan_jni_native_methods(ctx: &ElfContext) -> Array {
    use object::{Object, ObjectSection, ObjectSegment};
    let mut out = Array::new();
    let Ok(obj) = object::File::parse(&*ctx.raw) else {
        return out;
    };

    let is_64 = obj.is_64();
    let ptr_size = if is_64 { 8usize } else { 4usize };

    // Collect executable address ranges (.text, or PF_X PT_LOAD segments for LIAPP/stripped ELFs)
    let mut exec_ranges: Vec<(u64, u64)> = Vec::new();
    for sec in obj.sections() {
        if sec.kind() == object::SectionKind::Text && sec.size() > 16 {
            let start = sec.address();
            let end = start.saturating_add(sec.size());
            if end > start {
                exec_ranges.push((start, end));
            }
        }
    }
    if exec_ranges.is_empty() {
        for seg in obj.segments() {
            if let object::SegmentFlags::Elf { p_flags, .. } = seg.flags() {
                if (p_flags.0 & 1) != 0 && seg.size() > 0 {
                    let start = seg.address();
                    let end = start.saturating_add(seg.size());
                    if end > start {
                        exec_ranges.push((start, end));
                    }
                }
            }
        }
    }
    let is_exec = |addr: u64| -> bool {
        let clean = if is_64 { addr } else { addr & !1 };
        exec_ranges.iter().any(|&(s, e)| clean >= s && clean < e)
    };

    let is_valid_jni_sig = |s: &str| -> bool {
        if !s.starts_with('(') || s.len() < 3 || s.len() > 256 {
            return false;
        }
        let Some(close) = s.find(')') else {
            return false;
        };
        let ret = &s[close + 1..];
        !ret.is_empty()
            && matches!(
                ret.as_bytes()[0],
                b'V' | b'Z' | b'B' | b'C' | b'S' | b'I' | b'J' | b'F' | b'D' | b'L' | b'['
            )
    };

    let is_valid_ident = |s: &str| -> bool {
        !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
    };

    let mut data_regions: Vec<(u64, Vec<u8>)> = Vec::new();
    for sec in obj.sections() {
        let name = sec.name().unwrap_or("");
        if name == ".data" || name == ".data.rel.ro" || name == ".rodata" {
            if let Ok(data) = sec.data() {
                if data.len() > 16 {
                    data_regions.push((sec.address(), data.to_vec()));
                }
            }
        }
    }
    if data_regions.is_empty() {
        for seg in obj.segments() {
            if let Ok(data) = seg.data() {
                if data.len() > 16 {
                    data_regions.push((seg.address(), data.to_vec()));
                }
            }
        }
    }

    crate::elf_parser::relocate(&obj, &mut data_regions);
    let read_ptr = |data: &[u8], at: usize| -> u64 {
        let mut value = [0u8; 8];
        value[..ptr_size].copy_from_slice(&data[at..at + ptr_size]);
        u64::from_le_bytes(value)
    };

    for (_, data) in data_regions {
        let triplet_size = ptr_size * 3;
        let mut off = 0usize;
        while off + triplet_size <= data.len() && out.len() < MAX_MATCHES_PER_RULE {
            let p_name = read_ptr(&data, off);
            let p_sig = read_ptr(&data, off + ptr_size);
            let p_fn = read_ptr(&data, off + ptr_size * 2);

            if p_name != 0 && p_sig != 0 && is_exec(p_fn) {
                if let (Some(m_name), Some(m_sig)) = (
                    ctx.get_string_at_vaddr(p_name),
                    ctx.get_string_at_vaddr(p_sig),
                ) {
                    if is_valid_ident(&m_name) && is_valid_jni_sig(&m_sig) {
                        let mut m = Map::new();
                        m.insert("name".into(), Dynamic::from(m_name));
                        m.insert("signature".into(), Dynamic::from(m_sig));
                        m.insert("address".into(), Dynamic::from(p_fn as i64));
                        out.push(Dynamic::from(m));
                        off += triplet_size;
                        continue;
                    }
                }
            }
            off += ptr_size;
        }
    }

    out
}

fn find_enclosing_symbol(ctx: &ElfContext, vaddr: u64) -> Option<String> {
    // Delegates to the cached, binary-searched symbol index on ElfContext.
    // Previously this was an O(n) linear scan per finding.
    ctx.enclosing_symbol(vaddr)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The `word_boundary_*` tests pin the doc on `word_boundary_contains`
    // (underscore counts as a boundary); keep them in sync with it.

    #[test]
    fn contains_is_case_insensitive_by_default() {
        assert!(rule_matches("Friday", "frida", false, "contains"));
        assert!(rule_matches("FRIDA", "frida", false, "contains"));
    }

    #[test]
    fn friday_not_matched_when_case_sensitive() {
        // Regression: the Frida rule must not flag the word "Friday".
        assert!(!rule_matches("Friday", "frida", true, "contains"));
        // Real frida artifacts are lowercase and must still match.
        assert!(rule_matches("frida", "frida", true, "contains"));
        assert!(rule_matches(
            "/data/local/tmp/frida-server",
            "frida",
            true,
            "contains"
        ));
    }

    #[test]
    fn word_boundary_rejects_embedded_substring() {
        // "connect" must not match "disconnect" / "reconnect" / "connectivity".
        assert!(!rule_matches(
            "disconnect",
            "connect",
            true,
            "word_boundary"
        ));
        assert!(!rule_matches("reconnect", "connect", true, "word_boundary"));
        assert!(!rule_matches(
            "connectivity",
            "connect",
            true,
            "word_boundary"
        ));
        // Standalone symbol/string must match.
        assert!(rule_matches("connect", "connect", true, "word_boundary"));
        assert!(rule_matches(
            "posix_connect",
            "connect",
            true,
            "word_boundary"
        ));
        assert!(rule_matches("connect()", "connect", true, "word_boundary"));
    }

    #[test]
    fn word_boundary_handles_edges() {
        assert!(word_boundary_contains("connect", "connect"));
        assert!(word_boundary_contains(" connect ", "connect"));
        assert!(word_boundary_contains("a.connect.b", "connect"));
        assert!(!word_boundary_contains("xconnect", "connect"));
        assert!(!word_boundary_contains("connectx", "connect"));
        assert!(!word_boundary_contains("", "connect"));
        assert!(!word_boundary_contains("abc", ""));
    }

    #[test]
    fn word_boundary_is_case_aware_after_lowering() {
        // Default (case-insensitive) word_boundary: "Connect" matches "connect".
        assert!(rule_matches("Connect", "connect", false, "word_boundary"));
        // Case-sensitive: "Connect" must not match lowercase needle.
        assert!(!rule_matches("Connect", "connect", true, "word_boundary"));
    }

    #[test]
    fn word_boundary_finds_match_overlapping_rejected_one() {
        // Regression: after rejecting the occurrence at 1 (preceded by 'x'),
        // the old scan jumped past it and missed the valid one at 3.
        assert!(word_boundary_contains("xa.a.a", "a.a"));
        assert!(!rule_matches("x/su/su", "/su", true, "word_boundary"));
        assert!(!word_boundary_contains("aa", "aaa"));
    }

    #[test]
    fn word_boundary_multibyte_haystack_does_not_panic() {
        assert!(word_boundary_contains("日本 connect", "connect"));
        assert!(word_boundary_contains("é.connect", "connect"));
        assert!(!word_boundary_contains("日本xconnect", "connect"));
    }

    #[test]
    fn exact_mode() {
        assert!(rule_matches("frida", "frida", true, "exact"));
        assert!(!rule_matches("frida-server", "frida", true, "exact"));
        assert!(rule_matches("FRIDA", "frida", false, "exact"));
    }

    #[test]
    fn empty_needle_never_matches() {
        assert!(!rule_matches("anything", "", false, "contains"));
        assert!(!rule_matches("anything", "", false, "exact"));
        assert!(!rule_matches("anything", "", false, "word_boundary"));
    }

    #[test]
    fn parse_ida_pattern_roundtrip() {
        let p = parse_ida_pattern("01 00 ?? D4").unwrap();
        assert_eq!(p.len(), 4);
        assert_eq!(p[0], Some(0x01));
        assert_eq!(p[2], None);
        assert!(parse_ida_pattern("zz").is_err());
    }

    #[test]
    fn plugin_rule_deserializes_match_options() {
        // Ensures the JSON schema accepts case_sensitive + match_mode and that
        // defaults apply when omitted (backward compatibility).
        let with_opts: PluginRule = serde_json::from_str(
            r#"{"name":"r","type":"string","pattern":"connect","case_sensitive":true,"match_mode":"word_boundary"}"#,
        )
        .unwrap();
        assert!(with_opts.case_sensitive);
        assert_eq!(with_opts.match_mode, "word_boundary");

        let defaults: PluginRule =
            serde_json::from_str(r#"{"name":"r","type":"string","pattern":"frida"}"#).unwrap();
        assert!(!defaults.case_sensitive);
        assert_eq!(defaults.match_mode, "contains");
    }
}
