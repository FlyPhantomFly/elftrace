//! Cross-image function signatures (a small FLIRT).
//!
//! A stripped `libfoo.so` has no names, and a filename or a string is not
//! enough to tell `SSL_CTX_new` from `memcpy`. The usual fix is a signature
//! library: fingerprint a function from a build that still has symbols, then
//! look the fingerprint up in a target that lost them.
//!
//! The fingerprint here is deliberately simple and position independent:
//!
//! - Take the first [`DEFAULT_PREFIX`] bytes of the function body.
//! - Replace every immediate field that depends on where the function was
//!   linked (branch displacements, `adrp` pages, `add` immediates, literal
//!   loads) with zeros, so two builds of the same source hash the same.
//! - FNV-1a over the result.
//!
//! Matching compares the hash first and then the masked bytes, so a hash
//! collision cannot rename a function.

use crate::elf_parser::ElfContext;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Bytes hashed per function. Short enough that a tiny thunk still has a
/// signature, long enough that two unrelated functions rarely agree.
pub const DEFAULT_PREFIX: usize = 24;
/// A function shorter than this carries too little information to name.
pub const MIN_PREFIX: usize = 8;
/// Cap on the source library's function count, so a 100 MB library cannot
/// produce a signature file the phone struggles to parse.
pub const MAX_SIGNATURES: usize = 60_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Signature {
    pub name: String,
    /// Where the function sat in the reference image (informational).
    #[serde(default)]
    pub address: u64,
    pub size: u64,
    pub hash: u64,
    pub prefix: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureFile {
    /// `aarch64`, `arm`, `x86`, `x86_64` or `unknown`.
    pub arch: String,
    /// File name the signatures were built from.
    pub source: String,
    pub prefix_len: usize,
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
        name: String::new(),
        address,
        size: 0,
        hash: fnv1a(&prefix),
        prefix,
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
    let mut functions = Vec::new();
    let mut seen: HashMap<u64, ()> = HashMap::new();
    for sym in obj.dynamic_symbols().chain(obj.symbols()) {
        if functions.len() >= limit.min(MAX_SIGNATURES) {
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
        signature.name = name.to_string();
        signature.address = address;
        signature.size = sym.size();
        functions.push(signature);
    }
    Ok(SignatureFile {
        arch: arch.to_string(),
        source: ctx
            .path
            .rsplit('/')
            .next()
            .unwrap_or("reference.so")
            .to_string(),
        prefix_len: DEFAULT_PREFIX,
        functions,
    })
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
    for signature in &file.functions {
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
    let known: std::collections::HashSet<u64> = candidates.iter().map(|(a, _)| *a).collect();
    let discovered = crate::discovery::discover(ctx, crate::discovery::MAX_SCANNED_BYTES);
    if crate::request::cancelled() {
        return IdentifyReport::default();
    }
    candidates.extend(
        discovered
            .functions
            .into_iter()
            .filter(|f| is_unnamed(&f.name) && !known.contains(&f.address))
            .map(|f| (f.address, f.name)),
    );
    candidates.sort_unstable();
    candidates.dedup_by_key(|(a, _)| *a);
    let mut report = IdentifyReport {
        considered: candidates.len(),
        ..Default::default()
    };
    let mut renames = Vec::new();
    let total = candidates.len() as u64;
    for (index, (address, from)) in candidates.into_iter().enumerate() {
        if index.is_multiple_of(256) {
            if crate::request::cancelled() {
                // Nothing is renamed by a cancelled run; the MCP tool turns
                // this into the "cancelled" error.
                return IdentifyReport::default();
            }
            crate::request::progress(index as u64, total, "matching signatures");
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
            to: hit.name.clone(),
        });
        renames.push((address, hit.name.clone()));
    }
    // A name belongs to one function. When the same prologue turns up at
    // several addresses the bytes cannot say which one the name belongs to,
    // so none of them takes it.
    let mut uses: HashMap<String, usize> = HashMap::new();
    for (_, name) in &renames {
        *uses.entry(name.clone()).or_default() += 1;
    }
    renames.retain(|(_, name)| uses[name] == 1);
    report.matches.retain(|m| uses[&m.to] == 1);
    if crate::request::cancelled() {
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

pub fn to_json(file: &SignatureFile) -> Result<String, String> {
    serde_json::to_string(file).map_err(|e| format!("cannot encode signatures: {e}"))
}

pub fn from_json(text: &str) -> Result<SignatureFile, String> {
    serde_json::from_str(text).map_err(|e| format!("not a signature file: {e}"))
}
