//! Cross-image function signatures (a small FLIRT).
//!
//! A stripped `libfoo.so` has no names, and a filename or a string is not
//! enough to tell `SSL_CTX_new` from `memcpy`. The usual fix is a signature
//! library: fingerprint a function from a build that still has symbols, then
//! look the fingerprint up in a target that lost them.
//!
//! AArch64 signatures cover the **whole body**. Only what the linker fills in
//! is masked: call targets, `adrp` pages and the low 12 bits that go with
//! them. Structure offsets and constants stay, which is what tells two short
//! accessors apart ([`body_hash`]). A body also records whom it calls, and the
//! same body calls the same functions at the same places, so one match names
//! its callees too, even those too small or too common to match by themselves
//! ([`identify`]).
//!
//! The other architectures use the older form, a hash over the masked first
//! [`DEFAULT_PREFIX`] bytes. It is much weaker; a file written by an older
//! version holds it for AArch64 as well and still works.
//!
//! Matching compares sizes and 64-bit hashes of bodies, or the masked prefix
//! itself, so two functions are not confused by a hash collision in practice.

use crate::elf_parser::ElfContext;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::sync::Arc;

/// Bytes hashed per function. Short enough that a tiny thunk still has a
/// signature, long enough that two unrelated functions rarely agree.
pub const DEFAULT_PREFIX: usize = 24;
/// A function shorter than this carries too little information to name.
pub const MIN_PREFIX: usize = 8;
/// Cap on the source library's function count, so a 100 MB library cannot
/// produce a signature file the phone struggles to parse.
pub const MAX_SIGNATURES: usize = 60_000;
/// Shortest body that names a function by itself. Below this many unrelated
/// functions are the same few instructions; callers name those instead.
pub const MIN_BODY: u64 = 32;
/// Longest body hashed.
const MAX_BODY: u64 = 4 * 1024 * 1024;
/// Largest signature file read, after decompression.
const MAX_FILE: u64 = 256 * 1024 * 1024;
const FORMAT: u32 = 2;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Signature {
    /// Empty when two functions with different names have this body: it names
    /// nothing, but still says whom it calls.
    pub name: Arc<str>,
    /// Where the function sat in the reference image. Not stored in a file.
    pub address: u64,
    pub size: u64,
    /// Hash of the whole body, or of `prefix` when that is not empty.
    pub hash: u64,
    /// The masked first bytes; empty for a whole-body signature.
    pub prefix: Vec<u8>,
    /// Calls whose target has a name: instruction index and name.
    pub calls: Vec<(u32, Arc<str>)>,
    /// The library this came from, when several are used together. Not stored
    /// in a file.
    pub library: Arc<str>,
}

#[derive(Debug, Clone)]
pub struct SignatureFile {
    /// `aarch64`, `arm`, `x86`, `x86_64` or `unknown`.
    pub arch: String,
    /// File names the signatures were built from.
    pub source: String,
    pub functions: Vec<Signature>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IdentifyReport {
    /// Functions in the target that were considered (unnamed or `sub_*`).
    pub considered: usize,
    pub renamed: usize,
    pub matches: Vec<Match>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Match {
    pub address: u64,
    pub from: String,
    pub to: String,
    /// `to` for reading: a C++ name without its mangling.
    pub shown: String,
    /// `body`, `calls` (a matched function calls it) or `prefix`.
    pub by: String,
    /// Name of the signature library, empty for a single file.
    pub library: String,
}

/// Architecture as the matcher thinks of it; it decides how immediates are
/// masked, and a file built for one architecture only matches that one.
pub fn arch_of(e_machine: u32) -> &'static str {
    match e_machine {
        183 => "aarch64",
        40 => "arm",
        62 => "x86_64",
        3 => "x86",
        _ => "unknown",
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Zero the fields that change between links of the same source.
///
/// `aarch64` and `arm` are fixed-width, so the mask is exact per instruction.
/// x86 is variable-width; only the two branch encodings whose displacement
/// follows a known opcode are masked, which is enough for the prologue-shaped
/// functions a signature library usually holds.
pub fn mask_relocatable(arch: &str, bytes: &[u8]) -> Vec<u8> {
    match arch {
        "aarch64" => bytes
            .chunks_exact(4)
            .flat_map(|chunk| {
                let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let masked = mask_aarch64_word(word);
                masked.to_le_bytes()
            })
            .collect(),
        "arm" => bytes
            .chunks_exact(4)
            .flat_map(|chunk| {
                let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let masked = mask_arm_word(word);
                masked.to_le_bytes()
            })
            .collect(),
        "x86" | "x86_64" => mask_x86(bytes),
        _ => bytes.to_vec(),
    }
}

fn mask_aarch64_word(word: u32) -> u32 {
    // B / BL: op = 0b000101, imm26.
    if (word & 0x7C00_0000) == 0x1400_0000 {
        return word & 0xFC00_0000;
    }
    // ADR / ADRP: op with bit 31 set and bits 28-24 = 10000.
    if (word & 0x1F00_0000) == 0x1000_0000 {
        return word & 0x9F00_0000;
    }
    // ADD / SUB immediate (and the flag-setting forms): clear imm12 only,
    // keeping the shift bit so `add x0, x0, #1` still differs from `#1, lsl 12`.
    if (word & 0x1F00_0000) == 0x1100_0000 {
        return word & 0xFFC0_0FFF;
    }
    // LDR / STR (unsigned immediate and literal): clear the offset / imm19.
    if (word & 0x3B00_0000) == 0x3900_0000 {
        return word & 0xFFC0_0000;
    }
    // LDR literal: opc 01/00 with bits 25-24 = 00.
    if (word & 0x3B00_0000) == 0x1800_0000 {
        return word & 0xFF00_0000;
    }
    word
}

fn mask_arm_word(word: u32) -> u32 {
    // B / BL / BLX immediate: cond 1110, bits 27-24 = 101x.
    if (word & 0x0E00_0000) == 0x0A00_0000 {
        return word & 0xFF00_0000;
    }
    // LDR / STR literal from pc: leave the opcode, rt and rn only.
    if (word & 0x0F7F_0000) == 0x051F_0000 {
        return word & 0xFF1F_0000;
    }
    word
}

fn mask_x86(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let mut i = 0;
    while i < out.len() {
        match out[i] {
            0xE8 | 0xE9 => {
                for byte in out.iter_mut().skip(i + 1).take(4) {
                    *byte = 0;
                }
                i += 5;
            }
            0x0F if i + 1 < out.len() && (0x80..=0x8F).contains(&out[i + 1]) => {
                for byte in out.iter_mut().skip(i + 2).take(4) {
                    *byte = 0;
                }
                i += 6;
            }
            _ => i += 1,
        }
    }
    out
}

/// Hash of an AArch64 function body without what the linker filled in, and the
/// functions it calls or jumps to as (instruction index, address).
///
/// Linker relaxation is undone as well: an address taken through the GOT, by
/// `adrp` + `add` or by `nop` + `adr` hashes the same.
pub fn body_hash(address: u64, bytes: &[u8]) -> (u64, Vec<(u32, u64)>) {
    const NOP: u32 = 0xD503_201F;
    const ADRP: u32 = 0x9000_0000;
    const ADD: u32 = 0x9100_0000;
    let end = address.wrapping_add(bytes.len() as u64);
    let mut words: Vec<u32> = Vec::with_capacity(bytes.len() / 4);
    let mut calls = Vec::new();
    // Registers that hold a page address from `adrp`.
    let mut pages = 0u32;
    let mut previous = 0u32;
    for (index, chunk) in bytes.chunks_exact(4).enumerate() {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let pc = address.wrapping_add(4 * index as u64);
        let (rd, rn) = (word & 31, (word >> 5) & 31);
        let on_page = pages >> rn & 1 == 1;
        let mut out = word;
        if word & 0x7C00_0000 == 0x1400_0000 {
            // B / BL. A jump inside the function does not depend on the link.
            let offset = i64::from((word << 6) as i32 >> 4);
            let target = pc.wrapping_add(offset as u64);
            let link = word >> 31 == 1;
            if link || !(address..end).contains(&target) {
                calls.push((index as u32, target));
                out = word & 0xFC00_0000;
            }
            if link {
                pages &= !0x4007_FFFF;
            }
        } else if word & 0x9F00_0000 == ADRP {
            pages |= 1 << rd;
            out = ADRP | rd;
        } else if word & 0x9F00_0000 == 0x1000_0000 {
            pages &= !(1 << rd);
            out = 0x1000_0000 | rd;
            if previous == NOP {
                words[index - 1] = ADRP | rd;
                out = ADD | rd << 5 | rd;
            }
        } else if word & 0x7F80_0000 == 0x1100_0000 {
            // ADD immediate.
            if on_page {
                out = word & 0xFFC0_03FF;
            }
            pages &= !(1 << rd);
        } else if word & 0x3B00_0000 == 0x3900_0000 {
            // Load or store with an unsigned offset.
            if on_page {
                out = word & 0xFFC0_03FF;
                if out & 0xFFC0_0000 == 0xF940_0000 {
                    out = ADD | (out & 0x3FF);
                }
            }
            let loads = word >> 22 & 3 != 0 && word >> 26 & 1 == 0;
            if loads {
                pages &= !(1 << rd);
            }
        } else if word & 0x3B00_0000 == 0x1800_0000 {
            // LDR literal.
            out = word & 0xFF00_001F;
        }
        words.push(out);
        previous = word;
    }
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    (fnv1a(&bytes), calls)
}

/// [`body_hash`] of the function at `address` in the image.
fn body_of(ctx: &ElfContext, address: u64, size: u64) -> Option<(u64, Vec<(u32, u64)>)> {
    if !(MIN_BODY..=MAX_BODY).contains(&size) {
        return None;
    }
    let offset = ctx.vaddr_to_offset(address)? as usize;
    let end = offset.checked_add(size as usize)?;
    Some(body_hash(address, ctx.raw.get(offset..end)?))
}

/// Names that say nothing about the source: the compiler numbers these anew in
/// every build.
fn is_generated(name: &str) -> bool {
    name.starts_with('$')
        || is_unnamed(name)
        || [
            "OUTLINED_FUNCTION",
            "_GLOBAL__",
            "__cxx_global_",
            "__cfi_",
            "__typeid_",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// The qualified name without parameters, template arguments and anonymous
/// namespaces: `ns::f(int)` and `ns::f(long)` are one function whose
/// parameter types were renamed.
fn stem(name: &str) -> String {
    let full = shown(name);
    let full = full.replace("(anonymous namespace)::", "");
    let mut out = String::new();
    let mut depth = 0usize;
    for c in full.chars() {
        match c {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            '(' if depth == 0 => break,
            // What precedes is the return type of a template function.
            ' ' if depth == 0 => out.clear(),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    // `operator<`, `operator()` and the like do not survive this.
    if out.is_empty() || full.contains("operator") {
        return full;
    }
    out
}

fn shown(name: &str) -> String {
    crate::elf_parser::demangle_name(name).unwrap_or_else(|| name.to_string())
}

fn same_function(a: &str, b: &str) -> bool {
    a == b || (!a.is_empty() && !b.is_empty() && stem(a) == stem(b))
}

/// Put several files together, newest last. A body that has different names
/// in two of them keeps none, except when only the parameter types changed:
/// then the newer name stays.
pub fn merge(files: Vec<SignatureFile>) -> Result<SignatureFile, String> {
    let mut files = files.into_iter();
    let mut all = files.next().ok_or("no signatures")?;
    let mut bodies: HashMap<(u64, u64), usize> = HashMap::new();
    let mut prefixes: HashSet<(Arc<str>, u64)> = HashSet::new();
    let first = std::mem::take(&mut all.functions);
    add_functions(&mut all.functions, first, &mut bodies, &mut prefixes);
    for file in files {
        if file.arch != all.arch {
            return Err(format!(
                "signatures for {} and {} cannot be put together",
                all.arch, file.arch
            ));
        }
        for source in file.source.split(", ") {
            if !all.source.split(", ").any(|known| known == source) {
                all.source = format!("{}, {source}", all.source);
            }
        }
        add_functions(
            &mut all.functions,
            file.functions,
            &mut bodies,
            &mut prefixes,
        );
    }
    Ok(all)
}

fn add_functions(
    all: &mut Vec<Signature>,
    more: Vec<Signature>,
    bodies: &mut HashMap<(u64, u64), usize>,
    prefixes: &mut HashSet<(Arc<str>, u64)>,
) {
    use std::collections::hash_map::Entry;
    for signature in more {
        if !signature.prefix.is_empty() {
            if prefixes.insert((signature.name.clone(), signature.hash)) {
                all.push(signature);
            }
            continue;
        }
        match bodies.entry((signature.size, signature.hash)) {
            Entry::Vacant(place) => {
                place.insert(all.len());
                all.push(signature);
            }
            Entry::Occupied(place) => {
                let known = &mut all[*place.get()];
                known.library = signature.library;
                known.name = if same_function(&known.name, &signature.name) {
                    signature.name
                } else {
                    Arc::from("")
                };
                // The same body calls at the same places.
                let calls: HashMap<u32, Arc<str>> = signature.calls.into_iter().collect();
                known.calls.retain_mut(|(at, name)| match calls.get(at) {
                    Some(other) if same_function(name, other) => {
                        *name = other.clone();
                        true
                    }
                    _ => false,
                });
            }
        }
    }
}

/// Fingerprint of the function body at `address`, or `None` when the image
/// has no bytes there (BSS-only symbol, address outside the file).
pub fn fingerprint(ctx: &ElfContext, arch: &str, address: u64, len: usize) -> Option<Signature> {
    let offset = ctx.vaddr_to_offset(ctx.code_address(address))? as usize;
    let raw = &ctx.raw[..];
    let end = offset.checked_add(len.min(DEFAULT_PREFIX))?;
    if end > raw.len() {
        return None;
    }
    let prefix = mask_relocatable(arch, &raw[offset..end]);
    if prefix.len() < MIN_PREFIX {
        return None;
    }
    Some(Signature {
        address,
        hash: fnv1a(&prefix),
        prefix,
        ..Default::default()
    })
}

/// Build a signature file from a binary that still has symbol names.
pub fn build(ctx: &ElfContext, limit: usize) -> Result<SignatureFile, String> {
    let obj =
        object::File::parse(&ctx.raw[..]).map_err(|e| format!("Failed to parse ELF: {}", e))?;
    use object::{Object, ObjectSymbol};
    let e_machine = crate::elf_parser::machine_of(&obj);
    let arch = arch_of(e_machine);
    if arch == "unknown" {
        return Err("unsupported architecture for signatures".to_string());
    }
    let source = ctx
        .path
        .rsplit('/')
        .next()
        .unwrap_or("reference.so")
        .to_string();
    let limit = limit.min(MAX_SIGNATURES);
    if arch == "aarch64" {
        return merge(vec![SignatureFile {
            arch: arch.to_string(),
            source,
            functions: build_bodies(ctx, &obj, limit)?,
        }]);
    }
    let mut functions = Vec::new();
    let mut seen: HashMap<u64, ()> = HashMap::new();
    for sym in obj.dynamic_symbols().chain(obj.symbols()) {
        if functions.len() >= limit {
            break;
        }
        if sym.address() == 0 || sym.is_undefined() {
            continue;
        }
        let Ok(name) = sym.name() else { continue };
        if name.is_empty() || name.starts_with('$') {
            continue;
        }
        let address = ctx.code_address(sym.address());
        if seen.insert(address, ()).is_some() {
            continue;
        }
        // A data symbol (a jump table, a vtable) has no prologue to hash and
        // would only add noise to the table.
        if !ctx.is_executable_address(address) {
            continue;
        }
        let Some(mut signature) = fingerprint(ctx, arch, address, DEFAULT_PREFIX) else {
            continue;
        };
        signature.name = Arc::from(name);
        signature.address = address;
        signature.size = sym.size();
        functions.push(signature);
    }
    Ok(SignatureFile {
        arch: arch.to_string(),
        source,
        functions,
    })
}

fn build_bodies(
    ctx: &ElfContext,
    obj: &object::File<'_>,
    limit: usize,
) -> Result<Vec<Signature>, String> {
    use object::{Object, ObjectSymbol, SymbolKind};
    // One name per address, the same one in every build: exported before
    // local, then by the alphabet.
    let mut named: BTreeMap<u64, (bool, &str, u64)> = BTreeMap::new();
    for symbol in obj.dynamic_symbols().chain(obj.symbols()) {
        let Ok(name) = symbol.name() else { continue };
        // `.llvm.<number>` is added to a local name that LTO made global.
        let name = name.split(".llvm.").next().unwrap_or(name);
        if symbol.kind() != SymbolKind::Text
            || symbol.is_undefined()
            || symbol.address() == 0
            || name.is_empty()
            || is_generated(name)
        {
            continue;
        }
        let entry = (symbol.is_local(), name, symbol.size());
        named
            .entry(symbol.address())
            .and_modify(|known| {
                let size = known.2.max(entry.2);
                *known = (*known).min(entry);
                known.2 = size;
            })
            .or_insert(entry);
    }
    let shared: HashMap<u64, Arc<str>> = named
        .iter()
        .map(|(address, (_, name, _))| (*address, Arc::from(*name)))
        .collect();
    // A library calls its own exported functions through the PLT.
    let stubs: HashMap<u64, Arc<str>> = plt_names(ctx, obj);
    let total = named.len() as u64;
    let mut functions = Vec::new();
    for (index, (address, (_, _, size))) in named.iter().enumerate() {
        if functions.len() >= limit {
            break;
        }
        if index.is_multiple_of(256) {
            crate::request::check()?;
            crate::request::progress(index as u64, total, "reading functions");
        }
        let Some((hash, calls)) = body_of(ctx, *address, *size) else {
            continue;
        };
        functions.push(Signature {
            name: shared[address].clone(),
            address: *address,
            size: *size,
            hash,
            prefix: Vec::new(),
            calls: calls
                .into_iter()
                .filter_map(|(at, target)| {
                    let name = shared.get(&target).or_else(|| stubs.get(&target))?;
                    Some((at, name.clone()))
                })
                .collect(),
            ..Default::default()
        });
    }
    Ok(functions)
}

/// Named stubs in `.plt`: address to the function they lead to.
fn plt_names(ctx: &ElfContext, obj: &object::File<'_>) -> HashMap<u64, Arc<str>> {
    let ranges = plt_ranges(obj);
    ctx.syms_map
        .iter()
        .filter(|(address, _)| ranges.iter().any(|range| range.contains(address)))
        .filter_map(|(address, symbol)| {
            let name = symbol.sym.split('@').next()?;
            let named = !name.is_empty() && !name.starts_with('.') && !is_unnamed(name);
            named.then(|| (*address, Arc::from(name)))
        })
        .collect()
}

fn plt_ranges(obj: &object::File<'_>) -> Vec<std::ops::Range<u64>> {
    use object::{Object, ObjectSection};
    obj.sections()
        .filter(|section| section.name().is_ok_and(|name| name.starts_with(".plt")))
        .map(|section| section.address()..section.address().saturating_add(section.size()))
        .collect()
}

fn is_unnamed(name: &str) -> bool {
    name.starts_with("sub_") || name.starts_with("FUN_")
}

/// Name every `sub_*` function in `ctx` whose fingerprint matches the file.
/// With `apply`, the names are installed in the symbol table.
pub fn identify(ctx: &mut ElfContext, file: &SignatureFile, apply: bool) -> IdentifyReport {
    let obj = match object::File::parse(&ctx.raw[..]) {
        Ok(obj) => obj,
        Err(_) => return IdentifyReport::default(),
    };
    let arch = arch_of(crate::elf_parser::machine_of(&obj));
    if arch != file.arch {
        return IdentifyReport::default();
    }
    let mut by_hash: HashMap<u64, Vec<&Signature>> = HashMap::new();
    for signature in file.functions.iter().filter(|s| !s.prefix.is_empty()) {
        by_hash.entry(signature.hash).or_default().push(signature);
    }
    let mut candidates: Vec<(u64, String)> = ctx
        .syms_map
        .iter()
        .filter(|(_, sym)| is_unnamed(&sym.sym))
        .map(|(address, sym)| (*address, sym.sym.clone()))
        .collect();
    // A stripped library has no `sub_*` entries until something adds them, so
    // the symbol table alone leaves nothing to match. The functions the
    // discovery pass finds (call targets, `.eh_frame` FDEs, prologues) are the
    // real candidates there.
    let known: HashSet<u64> = candidates.iter().map(|(a, _)| *a).collect();
    let discovered = crate::discovery::discover(ctx, crate::discovery::MAX_SCANNED_BYTES);
    if crate::request::stopped() {
        return IdentifyReport::default();
    }
    candidates.extend(
        discovered
            .functions
            .iter()
            .filter(|f| is_unnamed(&f.name) && !known.contains(&f.address))
            .map(|f| (f.address, f.name.clone())),
    );
    candidates.sort_unstable();
    candidates.dedup_by_key(|(a, _)| *a);
    let mut report = IdentifyReport {
        considered: candidates.len(),
        ..Default::default()
    };
    let mut found = match_bodies(ctx, file, &discovered, &plt_ranges(&obj));
    if crate::request::stopped() {
        return IdentifyReport::default();
    }
    let mut renames: Vec<(u64, Arc<str>)> = Vec::new();
    let total = candidates.len() as u64;
    for (index, (address, from)) in candidates.into_iter().enumerate() {
        if index.is_multiple_of(256) {
            if crate::request::stopped() {
                // Nothing is renamed by a cancelled run; the MCP tool turns
                // this into the "cancelled" error.
                return IdentifyReport::default();
            }
            crate::request::progress(index as u64, total, "matching signatures");
        }
        if let Some((name, by, library)) = found.remove(&address) {
            report.matches.push(Match {
                address,
                from,
                to: name.to_string(),
                shown: shown(&name),
                by: by.to_string(),
                library: library.to_string(),
            });
            renames.push((address, name));
            continue;
        }
        if by_hash.is_empty() {
            continue;
        }
        let Some(probe) = fingerprint(ctx, arch, address, DEFAULT_PREFIX) else {
            continue;
        };
        let Some(bucket) = by_hash.get(&probe.hash) else {
            continue;
        };
        let hits: Vec<&&Signature> = bucket
            .iter()
            .filter(|sig| sig.prefix == probe.prefix)
            .collect();
        // Two different names with the same prologue (templates, identical
        // thunks) cannot be told apart by these bytes, so leave the function
        // named `sub_*` instead of guessing one of them.
        if hits.is_empty() || hits.iter().any(|hit| hit.name != hits[0].name) {
            continue;
        }
        let hit = hits[0];
        report.matches.push(Match {
            address,
            from,
            to: hit.name.to_string(),
            shown: shown(&hit.name),
            by: "prefix".to_string(),
            library: hit.library.to_string(),
        });
        renames.push((address, hit.name.clone()));
    }
    // A name belongs to one function. When the same prologue turns up at
    // several addresses the bytes cannot say which one the name belongs to,
    // so none of them takes it.
    // Nor does a name the image already has somewhere else.
    let mut uses: HashMap<Arc<str>, usize> = HashMap::new();
    for (_, name) in &renames {
        *uses.entry(name.clone()).or_default() += 1;
    }
    for symbol in ctx.syms_map.values() {
        if let Some(count) = uses.get_mut(symbol.sym.as_str()) {
            *count += 1;
        }
    }
    renames.retain(|(_, name)| uses[name] == 1);
    report.matches.retain(|m| uses[m.to.as_str()] == 1);
    if crate::request::stopped() {
        return IdentifyReport::default();
    }
    if apply {
        for (address, name) in renames {
            ctx.rename_function(address, &name);
        }
        report.renamed = report.matches.len();
    }
    report
}

/// A name that callers have for a function, how many do, and the library.
type Vote = (Arc<str>, u32, Arc<str>);

/// What to name as the origin of a match. The compiler links helpers such as
/// `__aarch64_ldadd8_relax` into every library, so finding one says nothing
/// about the library whose build it was learned from.
fn credit(name: &str, library: &Arc<str>) -> Arc<str> {
    let helper = name.starts_with("__aarch64_")
        || name.starts_with("__init_cpu_features")
        || matches!(
            name,
            "init_have_lse_atomics"
                | "__divti3"
                | "__modti3"
                | "__udivti3"
                | "__umodti3"
                | "__udivmodti4"
        );
    if helper {
        "compiler-rt".into()
    } else {
        library.clone()
    }
}

/// Names for the functions of `ctx` from whole-body signatures.
fn match_bodies(
    ctx: &ElfContext,
    file: &SignatureFile,
    discovered: &crate::discovery::DiscoveryReport,
    plt: &[std::ops::Range<u64>],
) -> HashMap<u64, (Arc<str>, &'static str, Arc<str>)> {
    let library: HashMap<(u64, u64), &Signature> = file
        .functions
        .iter()
        .filter(|signature| signature.prefix.is_empty())
        .map(|signature| ((signature.size, signature.hash), signature))
        .collect();
    let mut found = HashMap::new();
    if library.is_empty() {
        return found;
    }
    // Functions that have a name are looked up too: theirs is not replaced,
    // but they say who their callees are.
    let mut sizes: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for symbol in ctx.syms_map.values().filter(|s| s.size > 0) {
        sizes.insert(symbol.value, vec![symbol.size]);
    }
    for function in &discovered.functions {
        sizes
            .entry(function.address)
            .or_insert_with(|| guesses(ctx, function.address, function.size));
    }
    for (address, size) in &discovered.fde_sizes {
        sizes.insert(*address, vec![*size]);
    }
    let mut own: HashMap<u64, &Signature> = HashMap::new();
    let mut called: HashMap<u64, Vec<Vote>> = HashMap::new();
    let total = sizes.len() as u64;
    for (index, (address, sizes)) in sizes.iter().enumerate() {
        if index.is_multiple_of(256) {
            if crate::request::stopped() {
                return HashMap::new();
            }
            crate::request::progress(index as u64, total, "comparing functions");
        }
        let hit = sizes.iter().find_map(|size| {
            let (hash, calls) = body_of(ctx, *address, *size)?;
            Some((*library.get(&(*size, hash))?, calls))
        });
        let Some((signature, calls)) = hit else {
            continue;
        };
        if !signature.name.is_empty() {
            own.insert(*address, signature);
        }
        let mut names = signature.calls.iter().peekable();
        for (at, target) in calls {
            while names.next_if(|(place, _)| *place < at).is_some() {}
            let Some((_, name)) = names.next_if(|(place, _)| *place == at) else {
                continue;
            };
            if plt.iter().any(|range| range.contains(&target)) {
                continue;
            }
            let votes = called.entry(target).or_default();
            match votes.iter_mut().find(|(known, _, _)| known == name) {
                Some((_, count, _)) => *count += 1,
                None => votes.push((name.clone(), 1, signature.library.clone())),
            }
        }
    }
    for (address, signature) in &own {
        let name = &signature.name;
        // The callers know better: another name from them means that the body
        // is one of several equal ones.
        let agreed = match called.get(address) {
            None => true,
            Some(votes) => votes.iter().any(|(vote, _, _)| same_function(vote, name)),
        };
        if agreed {
            found.insert(
                *address,
                (name.clone(), "body", credit(name, &signature.library)),
            );
        }
    }
    for (address, votes) in called {
        if own.contains_key(&address) {
            continue;
        }
        let Some((name, _, library)) = votes
            .iter()
            .max_by_key(|(name, count, _)| (*count, name.clone()))
        else {
            continue;
        };
        if votes.iter().all(|(vote, _, _)| same_function(vote, name)) {
            found.insert(address, (name.clone(), "calls", credit(name, library)));
        }
    }
    found
}

/// Sizes to try for a function without unwind information: as measured, and
/// without the padding before the next function.
fn guesses(ctx: &ElfContext, address: u64, size: u64) -> Vec<u64> {
    let mut out = vec![size];
    let bytes = ctx
        .vaddr_to_offset(address)
        .and_then(|offset| ctx.raw.get(offset as usize..)?.get(..size as usize));
    if let Some(bytes) = bytes {
        let mut end = bytes.len() & !3;
        // NOP, UDF #0 and the traps some linkers fill gaps with.
        while end >= 4
            && matches!(
                u32::from_le_bytes([
                    bytes[end - 4],
                    bytes[end - 3],
                    bytes[end - 2],
                    bytes[end - 1]
                ]),
                0xD503_201F | 0 | 0xD420_0020 | 0xD438_7D00
            )
        {
            end -= 4;
        }
        if end as u64 != size {
            out.push(end as u64);
        }
    }
    out
}

/// The file as stored. Format 2 keeps names in one table and each property of
/// the functions in its own list; format 1 is a plain list of prefixes.
#[derive(Serialize, Deserialize)]
struct Stored {
    #[serde(default)]
    format: u32,
    arch: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    names: Vec<Arc<str>>,
    functions: StoredFunctions,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum StoredFunctions {
    Prefixes(Vec<StoredPrefix>),
    Bodies {
        /// Index into `names`, or null.
        name: Vec<Option<u32>>,
        size: Vec<u64>,
        body: Vec<u64>,
        /// Instruction index and name index, alternating.
        calls: Vec<Vec<u32>>,
    },
}

#[derive(Serialize, Deserialize)]
struct StoredPrefix {
    name: Arc<str>,
    #[serde(default)]
    address: u64,
    size: u64,
    hash: u64,
    prefix: Vec<u8>,
}

pub fn to_json(file: &SignatureFile) -> Result<String, String> {
    let prefixes = file.functions.iter().any(|f| !f.prefix.is_empty());
    let mut functions: Vec<&Signature> = file.functions.iter().collect();
    let stored = if prefixes {
        if file.functions.iter().any(|f| f.prefix.is_empty()) {
            return Err("signatures of two formats cannot be put in one file".to_string());
        }
        Stored {
            format: 1,
            arch: file.arch.clone(),
            source: file.source.clone(),
            names: Vec::new(),
            functions: StoredFunctions::Prefixes(
                functions
                    .iter()
                    .map(|f| StoredPrefix {
                        name: f.name.clone(),
                        address: f.address,
                        size: f.size,
                        hash: f.hash,
                        prefix: f.prefix.clone(),
                    })
                    .collect(),
            ),
        }
    } else {
        functions.sort_by(|a, b| (&a.name, a.size, a.hash).cmp(&(&b.name, b.size, b.hash)));
        let mut names: Vec<Arc<str>> = functions
            .iter()
            .flat_map(|f| std::iter::once(&f.name).chain(f.calls.iter().map(|(_, name)| name)))
            .filter(|name| !name.is_empty())
            .cloned()
            .collect();
        names.sort_unstable();
        names.dedup();
        let index: HashMap<&str, u32> = names.iter().map(|n| &**n).zip(0..).collect();
        Stored {
            format: FORMAT,
            arch: file.arch.clone(),
            source: file.source.clone(),
            functions: StoredFunctions::Bodies {
                name: functions
                    .iter()
                    .map(|f| index.get(&*f.name).copied())
                    .collect(),
                size: functions.iter().map(|f| f.size).collect(),
                body: functions.iter().map(|f| f.hash).collect(),
                calls: functions
                    .iter()
                    .map(|f| {
                        f.calls
                            .iter()
                            .flat_map(|(at, name)| [*at, index[&**name]])
                            .collect()
                    })
                    .collect(),
            },
            names,
        }
    };
    serde_json::to_string(&stored).map_err(|e| format!("cannot encode signatures: {e}"))
}

/// A signature file the user picked, for a library of `arch`, its matches
/// listed under `name`.
pub fn picked(text: &str, name: &str, arch: &str) -> Result<SignatureFile, String> {
    let mut file = from_json(text)?;
    if file.arch != arch {
        return Err(format!(
            "these signatures are for {} libraries, and this one is {arch}",
            file.arch
        ));
    }
    let library: Arc<str> = name.into();
    for signature in &mut file.functions {
        signature.library = library.clone();
    }
    Ok(file)
}

pub fn from_json(text: &str) -> Result<SignatureFile, String> {
    let bad = |what: &str| format!("not a signature file: {what}");
    let stored: Stored = serde_json::from_str(text).map_err(|e| bad(&e.to_string()))?;
    if stored.format > FORMAT {
        return Err(format!(
            "this signature file has format {}; this version reads up to {FORMAT}",
            stored.format
        ));
    }
    let functions = match stored.functions {
        StoredFunctions::Prefixes(list) => list
            .into_iter()
            .map(|f| Signature {
                name: f.name,
                address: f.address,
                size: f.size,
                hash: f.hash,
                prefix: f.prefix,
                ..Default::default()
            })
            .collect(),
        StoredFunctions::Bodies {
            name,
            size,
            body,
            calls,
        } => {
            if [size.len(), body.len(), calls.len()] != [name.len(); 3] {
                return Err(bad("its lists have different lengths"));
            }
            let named = |index: u32| -> Result<Arc<str>, String> {
                let name = stored.names.get(index as usize);
                name.cloned().ok_or_else(|| bad("a name is missing"))
            };
            name.into_iter()
                .zip(size)
                .zip(body)
                .zip(calls)
                .map(|(((name, size), hash), calls)| {
                    Ok(Signature {
                        name: name.map_or_else(|| Ok(Arc::from("")), named)?,
                        size,
                        hash,
                        calls: calls
                            .chunks_exact(2)
                            .map(|pair| Ok((pair[0], named(pair[1])?)))
                            .collect::<Result<_, String>>()?,
                        ..Default::default()
                    })
                })
                .collect::<Result<_, String>>()?
        }
    };
    Ok(SignatureFile {
        arch: stored.arch,
        source: stored.source,
        functions,
    })
}

/// Read a signature file, plain or gzip.
pub fn read(path: &std::path::Path) -> Result<SignatureFile, String> {
    let fail = |e: std::io::Error| format!("cannot read signatures '{}': {e}", path.display());
    let mut file = std::io::BufReader::new(std::fs::File::open(path).map_err(fail)?);
    let packed = std::io::BufRead::fill_buf(&mut file)
        .map_err(fail)?
        .starts_with(&[0x1F, 0x8B]);
    let mut text = String::new();
    let limit = MAX_FILE + 1;
    if packed {
        flate2::bufread::GzDecoder::new(file)
            .take(limit)
            .read_to_string(&mut text)
    } else {
        file.take(limit).read_to_string(&mut text)
    }
    .map_err(fail)?;
    if text.len() as u64 > MAX_FILE {
        return Err(format!("'{}' is too large for signatures", path.display()));
    }
    from_json(&text)
}

/// The bytes to write to `path`: gzip when the name ends in `.sigz`.
pub fn encode(file: &SignatureFile, path: &str) -> Result<Vec<u8>, String> {
    let json = to_json(file)?;
    if !path.ends_with(".sigz") {
        return Ok(json.into_bytes());
    }
    let mut out = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut out, json.as_bytes())
        .and_then(|()| out.finish())
        .map_err(|e| format!("cannot compress signatures: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiler_helpers_do_not_count_for_a_library() {
        let openssl: Arc<str> = "openssl-arm64".into();
        assert_eq!(&*credit("__aarch64_cas8_acq_rel", &openssl), "compiler-rt");
        assert_eq!(&*credit("__init_cpu_features", &openssl), "compiler-rt");
        assert_eq!(credit("X509_verify_cert", &openssl), openssl);
        assert_eq!(credit("__bn_mul4x_mont", &openssl), openssl);
    }
}
