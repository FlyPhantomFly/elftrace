//! Function discovery for stripped binaries.
//!
//! A stripped Android `.so` usually exports a handful of symbols and nothing
//! else: the symbol table is gone, so every screen that is keyed on symbols
//! (disassembly list, xrefs, call hierarchy) is empty for the binaries people
//! actually open. This module recovers function starts from the code itself:
//!
//! - Seed with the ELF entry point, the PLT section start and every symbol
//!   that already exists in `syms_map`.
//! - Sweep every executable region for direct call instructions
//!   (`bl`/`blx` on AArch64 and ARM, `call rel32` on x86) and treat each
//!   branch target as a function start.
//! - Discard targets outside executable regions (literal-pool false
//!   positives), then synthesize `sub_XXXXXXXX` names and conservative sizes
//!   from the distance to the next known function start.
//!
//! The scan is bounded by `max_scanned` bytes and `MAX_FUNCTIONS` functions so
//! a huge or adversarial binary cannot exhaust the phone's memory or the
//! caller's patience.

use crate::elf_parser::ElfContext;
use crate::model::SymsDTO;
use crate::xref::decode_arm64_branch_insn;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Refuse to scan more than this many bytes of executable code per call.
pub const MAX_SCANNED_BYTES: u64 = 32 * 1024 * 1024;
/// Upper bound on the number of discovered functions (keeps the symbol table,
/// the JSON response and the UI list bounded).
pub const MAX_FUNCTIONS: usize = 100_000;
/// Hard cap on recovered string references. A packed 100+ MB binary can
/// otherwise produce millions of adrp/add pairs, and the report JSON (and the
/// Kotlin-side list built from it) grows past the phone's heap and kills the
/// process. The cap keeps the Recover Functions pass bounded on any input.
pub const MAX_STRING_REFS: usize = 100_000;
/// A function guessed only by the distance to the next start is never given a
/// span larger than this; real code is far smaller and a 32 KiB span would
/// swallow unrelated bytes.
pub const MAX_FUNCTION_SPAN: u64 = 0x8000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredFunction {
    pub address: u64,
    pub name: String,
    pub size: u64,
    pub thumb: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiscoveryReport {
    /// Newly synthesized functions (not previously named by any symbol table).
    pub added: usize,
    /// Function starts that already had a symbol (used as scan seeds).
    pub known: usize,
    /// Bytes of executable code actually decoded.
    pub scanned_bytes: u64,
    /// True when a bound was hit and discovery is partial.
    pub truncated: bool,
    /// Exact sizes from `.eh_frame` FDEs, keyed by function start. Used to
    /// backfill sizes onto pre-existing symbols.
    pub fde_sizes: std::collections::HashMap<u64, u64>,
    /// PLT imports, as (stub address, resolved import name).
    pub plt_imports: Vec<(u64, String)>,
    /// (rodata string address, code address referencing it) from AArch64
    /// `adrp+add/ldr` scanning over executable regions.
    pub string_refs: Vec<(u64, u64)>,
    /// C++ vtable slots and class symbols recovered from `.data.rel.ro`
    /// (Itanium ABI: typeinfo/type-string header + run of code pointers).
    pub vtables: Vec<(u64, String)>,
    pub functions: Vec<DiscoveredFunction>,
}

impl DiscoveryReport {
    /// Small JSON payload for the JNI boundary: the full function list is large
    /// for a big library and is already available through `get_info()` after
    /// the discovered symbols are installed.
    pub fn to_summary_json(&self) -> String {
        serde_json::json!({
            "added": self.added,
            "known": self.known,
            "scanned_bytes": self.scanned_bytes,
            "truncated": self.truncated,
            "string_refs": self.string_refs.iter()
                .map(|(s, c)| serde_json::json!({"str": s, "code": c}))
                .collect::<Vec<_>>(),
        })
        .to_string()
    }
}

/// Whether `len` bytes at `base` are a place in memory. A damaged header can
/// put a section across the end of the address space; every scan below counts
/// addresses up from `base`, a few bytes past the last one.
fn addressable(base: u64, len: usize) -> bool {
    base.checked_add(len as u64 + 16).is_some()
}

fn exec_regions<'a>(obj: &'a object::File<'a>) -> Vec<(u64, &'a [u8])> {
    use object::{Object, ObjectSection, ObjectSegment};

    const SHF_EXECINSTR: u64 = 0x4;

    // Sections: only those holding machine instructions. An R E program
    // segment can also cover `.rela`, `.rodata` and `.eh_frame`, which hold no
    // functions, so a raw segment walk reports non-code addresses.
    let mut regions: Vec<(u64, &[u8])> = obj
        .sections()
        .filter(|sec| {
            sec.address() != 0
                && matches!(
                    sec.flags(),
                    object::SectionFlags::Elf { sh_flags, .. }
                        if sh_flags.0 & SHF_EXECINSTR != 0
                )
        })
        .filter_map(|sec| {
            sec.data()
                .ok()
                .filter(|data| !data.is_empty())
                .map(|data| (sec.address(), data))
        })
        .collect();
    // Packed binaries sometimes have unusable section headers; fall back to
    // the executable program segments.
    if regions.is_empty() {
        for seg in obj.segments() {
            if let object::SegmentFlags::Elf { p_flags, .. } = seg.flags() {
                if (p_flags.0 & 1) != 0 {
                    if let Ok(data) = seg.data() {
                        if !data.is_empty() {
                            regions.push((seg.address(), data));
                        }
                    }
                }
            }
        }
    }
    // And when neither section flags nor program headers describe code, fall
    // back to the classic code sections.
    if regions.is_empty() {
        for sec in obj.sections() {
            let name = sec.name().unwrap_or("");
            if matches!(name, ".text" | ".plt" | ".init" | ".fini") {
                if let Ok(data) = sec.data() {
                    if !data.is_empty() {
                        regions.push((sec.address(), data));
                    }
                }
            }
        }
    }
    regions.retain(|(base, data)| addressable(*base, data.len()));
    regions
}

pub fn in_exec_regions(regions: &[(u64, &[u8])], addr: u64) -> bool {
    regions
        .iter()
        .any(|(base, data)| addr >= *base && addr < base.saturating_add(data.len() as u64))
}

/// Detect one AArch64 frame-pointer prologue: `stp x29, x30, [sp, #imm]!`
/// (pre-index) or `stp x29, x30, [sp, #imm]` (signed offset). This is the
/// canonical first instruction of a frame-setting function on ARM64, so its
/// presence at a candidate start marks a real function beginning.
pub fn is_aarch64_fp_prologue(word: u32) -> bool {
    // STP (64-bit): opc 10 = pre-index, 01 = signed offset; Rt=29 (x29),
    // Rt2=30 (x30), Rn=31 (sp).
    let rt = word & 0x1F;
    let rn = (word >> 5) & 0x1F;
    let rt2 = (word >> 10) & 0x1F;
    let opc = (word >> 22) & 0x3;
    rt == 29 && rt2 == 30 && rn == 31 && (opc == 0b10 || opc == 0b01)
}

/// Bound the function that starts at `start`: scan forward to the first `ret`
/// (D65F03C0) at instruction granularity, never past `next_start`. Returns
/// the end address (exclusive), or `None` when no `ret` appears first.
pub fn scan_for_function_end_aarch64(
    base: u64,
    data: &[u8],
    start: u64,
    next_start: Option<u64>,
) -> Option<u64> {
    let limit = next_start
        .map(|n| n.min(base + data.len() as u64))
        .unwrap_or(base + data.len() as u64);
    let mut addr = start;
    while addr + 4 <= limit {
        let i = (addr - base) as usize;
        let word = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
        if word == 0xD65F_03C0 {
            return Some((addr + 4).min(limit));
        }
        addr += 4;
    }
    None
}

/// Scan an executable region for references into `rodata`, decoding the
/// canonical AArch64 `adrp Xn, #page` + `add Xn, Xn, #off` (and
/// `ldr Xn, [Xn, #off]`) idiom, and the single `adr Xn, #addr` a linker puts in
/// its place when the string is near. Returns `(string_addr, code_addr)` pairs —
/// the code address is the `add`/`ldr`/`adr` instruction that completes the
/// reference, which the UI can attribute to the function containing it.
/// `is_string` decides whether a rodata address holds a printable string.
pub fn scan_string_refs_aarch64(
    base: u64,
    data: &[u8],
    rodata: (u64, u64),
    is_string: impl Fn(u64) -> bool,
) -> Vec<(u64, u64)> {
    use std::collections::HashMap;
    let mut out = Vec::new();
    let mut adrp_regs: HashMap<u32, u64> = HashMap::new();
    let (ro_lo, ro_hi) = rodata;
    let mut addr = base.next_multiple_of(4);
    let end = base + data.len() as u64;
    while addr + 4 <= end {
        let i = (addr - base) as usize;
        let word = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());

        // ADR/ADRP Xn, #imm: bits 28-24 = 10000, bit 31 tells them apart.
        if ((word >> 24) & 0x1F) == 0b10000 {
            let rd = word & 0x1F;
            let immlo = (word >> 29) & 0x3;
            let immhi = (word >> 5) & 0x7_FFFF;
            let imm = ((immhi << 2) | immlo) as i64;
            let imm = if imm & (1 << 20) != 0 {
                imm - (1 << 21)
            } else {
                imm
            };
            let value = if word >> 31 == 1 {
                (addr & !0xFFF).wrapping_add((imm << 12) as u64)
            } else {
                let target = addr.wrapping_add(imm as u64);
                if target >= ro_lo && target < ro_hi && is_string(target) {
                    out.push((target, addr));
                }
                target
            };
            adrp_regs.insert(rd, value);
            addr += 4;
            continue;
        }

        let rd = word & 0x1F;
        let rn = (word >> 5) & 0x1F;
        let imm12 = u64::from((word >> 10) & 0xFFF);
        // ADD Xd, Xn, #imm12
        let sum = (word >> 22 == 0b10_0100_0100)
            .then(|| adrp_regs.get(&rn).map(|page| page.wrapping_add(imm12)))
            .flatten();
        // LDR Xt, [Xn, #imm12 * 8]
        let loaded = (word >> 22 == 0b11_1110_0101)
            .then(|| adrp_regs.get(&rn).map(|page| page.wrapping_add(imm12 * 8)))
            .flatten();
        if let Some(target) = sum.or(loaded) {
            if target >= ro_lo && target < ro_hi && is_string(target) {
                out.push((target, addr));
            }
        }

        // Forget the registers this instruction overwrites.
        match (word >> 25) & 0xF {
            // Data processing, with an immediate or registers.
            0b1000 | 0b1001 | 0b0101 | 0b1101 => {
                adrp_regs.remove(&rd);
            }
            // A call may change every caller-saved register.
            0b1010 | 0b1011 if word >> 26 == 0b10_0101 || word & 0xFFFF_FC1F == 0xD63F_0000 => {
                adrp_regs.retain(|register, _| (19..=28).contains(register));
            }
            // Loads into general registers (bit 22), one or a pair.
            0b0100 | 0b1100 if word & (1 << 22) != 0 => {
                adrp_regs.remove(&rd);
                if (word >> 27) & 0x7 == 0b101 {
                    adrp_regs.remove(&((word >> 10) & 0x1F));
                }
            }
            _ => {}
        }
        // `add x1, x0, #off` leaves an address a later load may start from.
        if let Some(sum) = sum {
            adrp_regs.insert(rd, sum);
        }
        addr += 4;
    }
    out
}

/// Recover C++ vtables and class names from `.data.rel.ro`.
///
/// Itanium ABI layout: before the function pointers of a vtable sit the
/// offset to the top of the object and a pointer to the class's `typeinfo`,
/// whose second word points at the mangled class name (`9MyService`,
/// `N7android7SurfaceE`). `data_rel_ro` must have its relocations applied
/// ([`crate::elf_parser::relocate`]): the pointers are zero in a 64-bit file.
/// `strings` are the sections a class name may lie in. Returns `(address,
/// name)` for the vtable and each of its slots.
pub fn scan_vtables(
    data_rel_ro: (u64, &[u8]),
    exec: &[(u64, u64)],
    strings: &[(u64, &[u8])],
    width: usize,
) -> Vec<(u64, String)> {
    let (base, data) = data_rel_ro;
    let word = |offset: usize| -> Option<u64> {
        let bytes = data.get(offset..offset.checked_add(width)?)?;
        let mut value = [0u8; 8];
        value[..width].copy_from_slice(bytes);
        Some(u64::from_le_bytes(value))
    };
    let in_exec = |address: u64| {
        exec.iter()
            .any(|(start, len)| address >= *start && address - start < *len)
    };
    let class_name = |address: u64| -> Option<String> {
        let (start, bytes) = strings
            .iter()
            .find(|(start, bytes)| address >= *start && address - start < bytes.len() as u64)?;
        let bytes = &bytes[(address - start) as usize..];
        let len = bytes.iter().take(1024).position(|&byte| byte == 0)?;
        // A leading `*` marks a type local to the library.
        let mangled = std::str::from_utf8(&bytes[..len])
            .ok()?
            .trim_start_matches('*');
        if !mangled.starts_with(|c: char| c.is_ascii_digit() || c == 'N' || c == 'S') {
            return None;
        }
        let symbol = cpp_demangle::Symbol::new(format!("_ZTS{mangled}")).ok()?;
        symbol
            .demangle()
            .ok()?
            .strip_prefix("typeinfo name for ")
            .map(str::to_string)
    };

    let mut out = Vec::new();
    let mut at = 2 * width;
    while at + width <= data.len() {
        if (at / width).is_multiple_of(1 << 16) && crate::request::stopped() {
            break;
        }
        let slots = (0..)
            .map_while(|slot| word(at + slot * width).filter(|pointer| in_exec(*pointer & !1)))
            .count();
        let class = (slots > 0)
            .then(|| {
                // Zero for the class itself, negative for its further bases.
                let to_top = word(at - 2 * width)?;
                let to_top = if width == 8 {
                    to_top as i64
                } else {
                    i64::from(to_top as u32 as i32)
                };
                if !(-0x10_0000..=0).contains(&to_top) {
                    return None;
                }
                let typeinfo = word(at - width)?.checked_sub(base)?;
                let name = class_name(word(usize::try_from(typeinfo).ok()?.checked_add(width)?)?)?;
                Some(if to_top == 0 {
                    name
                } else {
                    format!("{name} [base +{}]", -to_top)
                })
            })
            .flatten();
        if let Some(class) = class {
            let address = base + at as u64;
            out.push((address - 2 * width as u64, format!("vtable for {class}")));
            for slot in 0..slots {
                out.push((
                    address + (slot * width) as u64,
                    format!("{class}::vf{slot}"),
                ));
            }
        }
        at += width * slots.max(1);
    }
    out
}

/// Decode one executable region and collect the targets of *direct calls*.
///
/// Pure function of (architecture, base address, bytes) so it can be tested
/// with hand-encoded instructions and no fixture binary.
/// How often the call sweep looks for a cancel: every 1 MiB of code.
const SCAN_CHECK_BYTES: usize = 1 << 20;

/// Collect direct call targets in `data`. Inside an MCP request the sweep
/// stops early once the client cancels; the caller must then check
/// `crate::request::check()` before trusting the (partial) result.
pub fn scan_region_for_calls(e_machine: u64, base: u64, data: &[u8], out: &mut HashSet<u64>) {
    match e_machine {
        183 => {
            let mut i = 0usize;
            while i + 4 <= data.len() {
                if i.is_multiple_of(SCAN_CHECK_BYTES) && crate::request::stopped() {
                    return;
                }
                let word = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
                if word != 0 {
                    if let Some((to, kind, _)) = decode_arm64_branch_insn(word, base + i as u64) {
                        if kind == "Call" {
                            out.insert(to);
                        }
                    }
                }
                i += 4;
            }
        }
        40 => {
            // Thumb-2 BL/BLX (16-bit halfwords) plus classic ARM BL/BLX.
            let mut i = 0usize;
            while i + 4 <= data.len() {
                if i.is_multiple_of(SCAN_CHECK_BYTES) && crate::request::stopped() {
                    return;
                }
                let hw1 = u16::from_le_bytes(data[i..i + 2].try_into().unwrap());
                let hw2 = u16::from_le_bytes(data[i + 2..i + 4].try_into().unwrap());
                if (hw1 & 0xF800) == 0xF000 && (hw2 & 0xC000) == 0xC000 {
                    let from = base + i as u64;
                    let s = ((hw1 >> 10) & 1) as i64;
                    let imm10 = (hw1 & 0x03FF) as i64;
                    let j1 = ((hw2 >> 13) & 1) as i64;
                    let j2 = ((hw2 >> 11) & 1) as i64;
                    let i1 = (!(j1 ^ s)) & 1;
                    let i2 = (!(j2 ^ s)) & 1;
                    let imm11 = (hw2 & 0x07FF) as i64;
                    let mut imm =
                        (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
                    if s != 0 {
                        imm |= !0x01FF_FFFF;
                    }
                    // `bl` stays in Thumb (bit 0 of the target says so);
                    // `blx` switches to word-aligned ARM code.
                    out.insert(if hw2 & 0x1000 != 0 {
                        (from + 4).wrapping_add(imm as u64) | 1
                    } else {
                        ((from + 4) & !3).wrapping_add(imm as u64) & !3
                    });
                }
                // ARM-mode instructions are 4-byte aligned; decoding them on the
                // 2-byte halfword walk would read misaligned garbage.
                let word = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
                let is_bl =
                    (word & 0x0F00_0000) == 0x0B00_0000 && (word & 0xF000_0000) != 0xF000_0000;
                let is_blx = (word & 0xFE00_0000) == 0xFA00_0000;
                if (is_bl || is_blx) && i.is_multiple_of(4) {
                    let from = base + i as u64;
                    let mut imm24 = (word & 0x00FF_FFFF) as i64;
                    if (imm24 & 0x0080_0000) != 0 {
                        imm24 |= !0x00FF_FFFF;
                    }
                    let h = if is_blx {
                        (((word >> 24) & 1) as i64) << 1
                    } else {
                        0
                    };
                    let target = (from + 8).wrapping_add(((imm24 << 2) | h) as u64);
                    out.insert(if is_blx { target | 1 } else { target });
                }
                i += 2;
            }
        }
        _ => {
            sweep_x86(
                e_machine as u32,
                base,
                data,
                &mut |_, _, mnemonic, operands| {
                    if mnemonic == "call" {
                        out.extend(immediate_target(operands));
                    }
                },
            );
        }
    }
}

/// The target of a direct `call 0x1234` or `jmp 0x1234`.
pub(crate) fn immediate_target(operands: &str) -> Option<u64> {
    let digits = operands.trim().strip_prefix("0x")?;
    u64::from_str_radix(digits, 16).ok()
}

/// Called with `(address, bytes, mnemonic, operands)` of each instruction.
type InstructionVisitor<'a> = &'a mut dyn FnMut(u64, &[u8], &str, &str);

/// Decode x86 code from start to end, calling `visit(address, bytes, mnemonic,
/// operands)`. Capstone stops at a byte it cannot decode (data between
/// functions); the sweep goes on one byte later instead of losing the rest.
/// Stops early when the request is canceled.
pub(crate) fn sweep_x86(e_machine: u32, base: u64, data: &[u8], visit: InstructionVisitor) {
    use capstone::prelude::*;
    let mode = if e_machine == 62 {
        arch::x86::ArchMode::Mode64
    } else {
        arch::x86::ArchMode::Mode32
    };
    let Ok(cs) = Capstone::new().x86().mode(mode).build() else {
        return;
    };
    const CHUNK: usize = 1 << 16;
    let mut offset = 0usize;
    while offset < data.len() {
        if crate::request::stopped() {
            return;
        }
        let end = (offset + CHUNK).min(data.len());
        let mut next = offset;
        if let Ok(instructions) = cs.disasm_all(&data[offset..end], base + offset as u64) {
            for instruction in instructions.iter() {
                next += instruction.bytes().len();
                visit(
                    instruction.address(),
                    instruction.bytes(),
                    instruction.mnemonic().unwrap_or(""),
                    instruction.op_str().unwrap_or(""),
                );
            }
        }
        offset = next.max(offset + 1);
    }
}

fn synthesized_name(addr: u64) -> String {
    format!("sub_{:08X}", addr)
}

/// Recover function starts from `.eh_frame` FDEs.
///
/// Release builds keep `.eh_frame` for stack unwinding, and every FDE's
/// `pc_begin` is the exact start of a real function — no heuristic, no
/// false positives. The FDE also encodes the function's size (`pc_range`),
/// so a function recovered here gets a precise span instead of the
/// distance-to-next-start guess. Returns `(pc_begin, size)` pairs.
/// `base` is the section's address, which position-relative pointers count
/// from. Pointers are read the way the entry's CIE says (`zR`); an encoding
/// Android compilers do not use skips that entry.
pub fn scan_eh_frame(base: u64, data: &[u8], width: usize) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut encodings: HashMap<usize, Option<u8>> = HashMap::new();
    let mut i = 0usize;
    while i + 8 <= data.len() {
        let length = u32::from_le_bytes(data[i..i + 4].try_into().unwrap()) as usize;
        if length == 0 || length == 0xFFFF_FFFF {
            break; // the terminator, or DWARF64, which Android does not ship
        }
        let start = i + 4;
        let Some(entry) = start
            .checked_add(length)
            .and_then(|end| data.get(start..end))
        else {
            break;
        };
        if entry.len() < 4 {
            break;
        }
        // Zero for a CIE, else the distance back to the entry's CIE.
        let id = u32::from_le_bytes(entry[0..4].try_into().unwrap()) as usize;
        if let Some(cie) = (id != 0).then(|| start.checked_sub(id)).flatten() {
            let encoding = *encodings
                .entry(cie)
                .or_insert_with(|| cie_pointer_encoding(data, cie));
            let field = base.wrapping_add(start as u64 + 4);
            let found =
                encoding.and_then(|encoding| read_fde_bounds(encoding, width, &entry[4..], field));
            if let Some((begin, size)) = found {
                if begin != 0 && size > 0 {
                    out.push((begin, size));
                }
            }
        }
        i = start + length;
    }
    out
}

/// The FDE pointer encoding (`DW_EH_PE_*`) the CIE at `at` declares.
fn cie_pointer_encoding(data: &[u8], at: usize) -> Option<u8> {
    let length = u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize;
    let entry = data.get(at + 4..(at + 4).checked_add(length)?)?;
    if entry.get(0..4)? != [0; 4] {
        return None;
    }
    let version = *entry.get(4)?;
    let text = entry.get(5..)?;
    let len = text.iter().position(|&byte| byte == 0)?;
    let augmentation = &text[..len];
    if !augmentation.starts_with(b"z") {
        return augmentation.is_empty().then_some(0);
    }
    let mut at = 5 + len + 1;
    let skip_leb = |at: &mut usize| -> Option<()> {
        while entry.get(*at)? & 0x80 != 0 {
            *at += 1;
        }
        *at += 1;
        Some(())
    };
    skip_leb(&mut at)?; // code alignment
    skip_leb(&mut at)?; // data alignment
    if version == 1 {
        at += 1; // return address register
    } else {
        skip_leb(&mut at)?;
    }
    skip_leb(&mut at)?; // augmentation length
    for item in &augmentation[1..] {
        match item {
            b'R' => return entry.get(at).copied(),
            b'L' => at += 1,
            b'P' => {
                at += 1 + match entry.get(at)? & 0x0f {
                    0x02 | 0x0a => 2,
                    0x03 | 0x0b => 4,
                    0x04 | 0x0c => 8,
                    _ => return None,
                }
            }
            b'S' | b'B' | b'G' => {}
            _ => return None,
        }
    }
    Some(0)
}

/// `(start, size)` from the two pointers that open an FDE at address `field`.
fn read_fde_bounds(encoding: u8, width: usize, bytes: &[u8], field: u64) -> Option<(u64, u64)> {
    let size = match encoding & 0x0f {
        0x00 => width,
        0x03 | 0x0b => 4,
        0x04 | 0x0c => 8,
        _ => return None,
    };
    let read = |at: usize| -> Option<u64> {
        let mut value = [0u8; 8];
        value[..size].copy_from_slice(bytes.get(at..at + size)?);
        Some(u64::from_le_bytes(value))
    };
    let first = read(0)?;
    let first = if encoding & 0x0f == 0x0b {
        first as u32 as i32 as i64 as u64
    } else {
        first
    };
    let begin = match encoding & 0xf0 {
        0x00 => first,
        0x10 => field.wrapping_add(first),
        _ => return None,
    };
    let begin = if width == 4 {
        begin & 0xffff_ffff
    } else {
        begin
    };
    Some((begin, read(size)?))
}

/// Bounds of the `.eh_frame` FDE that covers `address`, as `(start, size)`.
///
/// The table is read once per file and searched after that. Returns `None` when
/// the file has no `.eh_frame`, when no FDE covers the address, or when the
/// addressing is a form this scanner does not decode.
pub fn fde_bounds_for(ctx: &ElfContext, address: u64) -> Option<(u64, u64)> {
    let table = ctx.unwind_table();
    let after = table.partition_point(|row| row.start <= address);
    // Nested/duplicate FDEs: keep the innermost, i.e. the latest start.
    table[..after]
        .iter()
        .rev()
        .take_while(|row| row.reach > address)
        .find(|row| address - row.start < row.size)
        .map(|row| (row.start, row.size))
}

/// One `.eh_frame` entry of [`ElfContext::unwind_table`].
#[derive(Debug, Clone, Copy)]
pub struct UnwindRow {
    pub start: u64,
    pub size: u64,
    /// The furthest end among this entry and those before it, so a search
    /// going back knows when none can cover an address any more.
    pub reach: u64,
}

/// `.eh_frame` by way of `PT_GNU_EH_FRAME`, which points at it: the address it
/// is loaded at and its bytes, up to the end of its segment.
fn eh_frame_by_segment(raw: &[u8], is_64: bool) -> Option<(u64, &[u8])> {
    let segments = crate::elf_parser::extract_elf_segments(raw, is_64);
    let header = segments.iter().find(|s| s.p_type == "GNU_EH_FRAME")?;
    let at = usize::try_from(header.offset).ok()?;
    let bytes = raw.get(at..at.checked_add(8)?)?;
    // Version 1, and a pointer of four signed bytes counted from itself, as
    // the GNU and LLVM linkers write it.
    if bytes[0] != 1 || bytes[1] != 0x1b {
        return None;
    }
    let relative = i64::from(i32::from_le_bytes(bytes[4..8].try_into().ok()?));
    let mut address = header.vaddr.wrapping_add(4).wrapping_add(relative as u64);
    if !is_64 {
        address &= 0xffff_ffff;
    }
    let load = segments
        .iter()
        .find(|s| s.p_type == "PT_LOAD" && address >= s.vaddr && address - s.vaddr < s.filesz)?;
    let start = usize::try_from(load.offset.checked_add(address - load.vaddr)?).ok()?;
    let end = usize::try_from(load.offset.checked_add(load.filesz)?).ok()?;
    Some((address, raw.get(start..end.min(raw.len()))?))
}

/// Every `.eh_frame` entry of `raw`, by start address.
pub fn read_unwind_table(raw: &[u8]) -> Vec<UnwindRow> {
    use object::{Object, ObjectSection};

    let Ok(obj_file) = object::File::parse(raw) else {
        return Vec::new();
    };
    let found = match obj_file.section_by_name(".eh_frame") {
        Some(section) => section.data().ok().map(|data| (section.address(), data)),
        // The section headers are gone or damaged; the program headers stay.
        None => eh_frame_by_segment(raw, obj_file.is_64()),
    };
    let Some((address, data)) = found else {
        return Vec::new();
    };
    let width = if obj_file.is_64() { 8 } else { 4 };
    let mut entries = scan_eh_frame(address, data, width);
    entries.sort_unstable();
    let mut reach = 0;
    entries
        .into_iter()
        .map(|(start, size)| {
            reach = reach.max(start.saturating_add(size));
            UnwindRow { start, size, reach }
        })
        .collect()
}

/// Discover function starts without mutating the context.
pub fn discover(ctx: &ElfContext, max_scanned: u64) -> DiscoveryReport {
    use object::{Object, ObjectSection};

    let mut report = DiscoveryReport::default();
    let obj_file = match object::File::parse(&*ctx.raw) {
        Ok(f) => f,
        Err(_) => return report,
    };
    let e_machine = match obj_file.architecture() {
        object::Architecture::Arm => 40u64,
        object::Architecture::Aarch64 => 183,
        object::Architecture::X86_64 => 62,
        object::Architecture::I386 => 3,
        _ => return report,
    };
    let regions = exec_regions(&obj_file);
    if regions.is_empty() {
        return report;
    }

    let align = |addr: u64| -> u64 {
        if e_machine == 40 {
            addr & !1
        } else {
            addr
        }
    };

    // Seeds: everything already named that is executable code.
    let mut seeds: HashSet<u64> = HashSet::new();
    let entry = align(obj_file.entry());
    if in_exec_regions(&regions, entry) {
        seeds.insert(entry);
    }
    for (&addr, sym) in &ctx.syms_map {
        let a = align(addr);
        let _ = sym;
        if in_exec_regions(&regions, a) {
            seeds.insert(a);
        }
    }
    for sec in obj_file.sections() {
        if sec.name().unwrap_or("") == ".plt" {
            let a = align(sec.address());
            if in_exec_regions(&regions, a) {
                seeds.insert(a);
            }
        }
    }
    report.known = seeds.len();

    // `.eh_frame` FDEs: exact function starts and sizes, no heuristics. These
    // are trusted over anything the call scan infers.
    let width = if obj_file.is_64() { 8 } else { 4 };
    let mut fde_sizes: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
    for sec in obj_file.sections() {
        if sec.name().unwrap_or("") == ".eh_frame" {
            if let Ok(data) = sec.data() {
                for (start, size) in scan_eh_frame(sec.address(), data, width) {
                    if in_exec_regions(&regions, start) {
                        fde_sizes.insert(align(start), size);
                    }
                }
            }
        }
    }

    // Sweep for call targets.
    let mut targets: HashSet<u64> = HashSet::new();
    let mut budget = max_scanned;
    let total_budget = regions
        .iter()
        .map(|(_, data)| data.len() as u64)
        .sum::<u64>()
        .min(max_scanned);
    for (base, data) in &regions {
        if budget == 0 {
            report.truncated = true;
            break;
        }
        crate::request::progress(report.scanned_bytes, total_budget, "scanning for calls");
        let slice_len = (*data).len().min(budget as usize);
        scan_region_for_calls(e_machine, *base, &data[..slice_len], &mut targets);
        if crate::request::stopped() {
            // A partial sweep: the caller's `request::check()` reports it.
            return report;
        }
        report.scanned_bytes += slice_len as u64;
        budget = budget.saturating_sub(slice_len as u64);
        if slice_len < (*data).len() {
            report.truncated = true;
        }
    }

    // Only on ARM32 can a target be Thumb, and that has no `.eh_frame`.
    let mut new_starts: HashMap<u64, bool> = fde_sizes
        .keys()
        .filter(|start| !seeds.contains(start))
        .take(MAX_FUNCTIONS)
        .map(|start| (*start, false))
        .collect();
    for t in targets {
        let a = align(t);
        if a == 0 || seeds.contains(&a) || !in_exec_regions(&regions, a) {
            continue;
        }
        let thumb = e_machine == 40 && (t & 1) != 0;
        new_starts
            .entry(a)
            .and_modify(|prev| *prev = *prev || thumb)
            .or_insert(thumb);
        if seeds.len() + new_starts.len() >= MAX_FUNCTIONS {
            report.truncated = true;
            break;
        }
    }

    // Sizes: the distance to the next known start, clamped.
    let mut all_starts: Vec<u64> = seeds
        .iter()
        .copied()
        .chain(new_starts.keys().copied())
        .collect();
    all_starts.sort_unstable();
    all_starts.dedup();
    let next_start = |addr: u64| -> Option<u64> {
        let idx = all_starts.partition_point(|s| *s <= addr);
        all_starts.get(idx).copied()
    };
    let region_end = |addr: u64| -> Option<u64> {
        regions
            .iter()
            .find(|(base, data)| addr >= *base && addr < base.saturating_add(data.len() as u64))
            .map(|(base, data)| base.saturating_add(data.len() as u64))
    };

    let mut functions: Vec<DiscoveredFunction> = new_starts
        .iter()
        .map(|(&addr, &thumb)| {
            // Priority: FDE size (exact) > prologue-bounded scan (good) >
            // distance-to-next-start guess (last resort).
            let size = fde_sizes
                .get(&addr)
                .copied()
                .or_else(|| {
                    next_start(addr)
                        .filter(|_| e_machine == 183)
                        .and_then(|next| {
                            let region = regions.iter().find(|(b, d)| {
                                addr >= *b && addr < b.saturating_add(d.len() as u64)
                            });
                            region
                                .and_then(|(b, d)| {
                                    scan_for_function_end_aarch64(*b, d, addr, Some(next))
                                })
                                .filter(|end| end > &addr)
                                .map(|end| end - addr)
                        })
                })
                .or_else(|| {
                    next_start(addr)
                        .or_else(|| region_end(addr))
                        .map(|next| next.saturating_sub(addr))
                        .filter(|s| *s >= 4)
                })
                .map(|s| s.min(MAX_FUNCTION_SPAN))
                .unwrap_or(0);
            DiscoveredFunction {
                address: addr,
                name: synthesized_name(addr),
                size,
                thumb,
            }
        })
        .collect();
    functions.sort_by_key(|f| f.address);
    report.added = functions.len();
    report.functions = functions;
    report.fde_sizes = fde_sizes;
    // PLT imports: every named stub in .plt range, sorted by address.
    if let Some(plt) = obj_file.section_by_name(".plt") {
        let plt_lo = plt.address();
        let plt_hi = plt_lo.saturating_add(plt.size());
        report.plt_imports = ctx
            .syms_map
            .iter()
            .filter(|(a, s)| {
                **a >= plt_lo && **a < plt_hi && !s.sym.starts_with('.') && !s.sym.is_empty()
            })
            .map(|(a, s)| (*a, s.sym.clone()))
            .collect();
        report.plt_imports.sort_by_key(|(a, _)| *a);
    }
    // String refs: adrp+add/ldr into .rodata (and .data.rel.ro) where a
    // NUL-terminated printable string lives.
    let ro_sections: Vec<(u64, &[u8])> = obj_file
        .sections()
        .filter_map(|s| {
            let n = s.name().unwrap_or("");
            if matches!(n, ".rodata" | ".data.rel.ro" | ".data") {
                let data = s.data().ok()?;
                addressable(s.address(), data.len()).then_some((s.address(), data))
            } else {
                None
            }
        })
        .collect();
    let looks_like_string = |addr: u64| -> bool {
        for (base, data) in &ro_sections {
            if addr >= *base && addr < base + data.len() as u64 {
                let off = (addr - base) as usize;
                let bytes = &data[off..];
                if bytes.len() < 2 {
                    return false;
                }
                let take = bytes.len().min(256);
                let s = &bytes[..take];
                let run = s
                    .iter()
                    .take_while(|&&b| (0x20..0x7F).contains(&b) || b == b'\t' || b == b'\n')
                    .count();
                // The string list shows a run of 4 however it ends, so a use
                // of one counts; a shorter one has to end like a string.
                let ended = s.get(run).is_none_or(|&b| b == 0);
                return run >= 4 || (run >= 2 && ended);
            }
        }
        false
    };
    let mut string_refs = Vec::new();
    'refs: for (base, data) in &regions {
        if e_machine != 183 {
            break; // the scan decodes AArch64 only
        }
        for r in scan_string_refs_aarch64(
            *base,
            data,
            (
                ro_sections.first().map(|(b, _)| *b).unwrap_or(0),
                ro_sections
                    .last()
                    .map(|(b, d)| b + d.len() as u64)
                    .unwrap_or(0),
            ),
            looks_like_string,
        ) {
            if string_refs.len() >= MAX_STRING_REFS {
                break 'refs;
            }
            string_refs.push(r);
        }
    }
    string_refs.sort();
    string_refs.dedup();
    report.string_refs = string_refs;
    let mut relocated: Vec<(u64, Vec<u8>)> = obj_file
        .sections()
        .filter(|section| section.name() == Ok(".data.rel.ro"))
        .filter_map(|section| Some((section.address(), section.data().ok()?.to_vec())))
        .filter(|(base, data)| addressable(*base, data.len()))
        .collect();
    crate::elf_parser::relocate(&obj_file, &mut relocated);
    let exec: Vec<(u64, u64)> = regions.iter().map(|(b, d)| (*b, d.len() as u64)).collect();
    for (base, data) in &relocated {
        report
            .vtables
            .extend(scan_vtables((*base, data), &exec, &ro_sections, width));
    }
    report
}

impl ElfContext {
    /// Discover function starts and install them as `sub_XXXXXXXX` symbols.
    /// Existing symbols are never overwritten. Returns the report (which lists
    /// only the newly added functions).
    pub fn discover_functions(&mut self, max_scanned: u64) -> DiscoveryReport {
        let report = discover(self, max_scanned);
        if report.functions.is_empty() {
            return report;
        }
        for f in &report.functions {
            self.syms_map.entry(f.address).or_insert(SymsDTO {
                sym: f.name.clone(),
                value: f.address,
                size: f.size,
                thumb: f.thumb,
                demangled: None,
                jni_class: None,
                jni_method: None,
                json: None,
            });
        }
        // FDE functions that were already symbol-named still get their exact
        // size backfilled when the existing entry has none.
        for (addr, size) in &report.fde_sizes {
            if let Some(sym) = self.syms_map.get_mut(addr) {
                if sym.size == 0 {
                    sym.size = *size;
                }
            }
        }
        self.invalidate_symbol_caches();
        report
    }
}

#[cfg(test)]
mod exec_regions_tests {
    use super::*;

    #[test]
    fn exec_regions_are_the_exec_sections_when_sections_exist() {
        use object::{Object, ObjectSection};
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/emu_sample.so");
        let raw = std::fs::read(path).expect("fixture is committed");
        let obj = object::File::parse(&*raw).expect("fixture parses");
        const SHF_EXECINSTR: u64 = 0x4;
        let expected: Vec<(u64, u64)> = obj
            .sections()
            .filter(|sec| {
                sec.address() != 0
                    && matches!(
                        sec.flags(),
                        object::SectionFlags::Elf { sh_flags, .. }
                            if sh_flags.0 & SHF_EXECINSTR != 0
                    )
            })
            .map(|sec| (sec.address(), sec.address() + sec.size()))
            .collect();
        assert!(!expected.is_empty(), "fixture has executable sections");

        let spans: Vec<(u64, u64)> = exec_regions(&obj)
            .into_iter()
            .map(|(addr, data)| (addr, addr + data.len() as u64))
            .collect();
        // The whole R E segment (which here also covers inter-section padding)
        // must not come back as one region: discovery would report functions
        // outside the code sections.
        assert_eq!(spans, expected);
    }
}
