use crate::disasm::disassemble;
use crate::elf_parser::ElfContext;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, VecDeque};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XRefItem {
    pub from_address: u64,
    pub to_address: u64,
    pub kind: String,
    pub instruction: String,
    pub caller_func: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XRefResponse {
    pub target_address: u64,
    pub refs: Vec<XRefItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalleeItem {
    pub target_address: u64,
    pub target_name: String,
    pub instruction: String,
    pub call_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallHierarchy {
    pub function_address: u64,
    pub function_name: String,
    pub callers: Vec<XRefItem>,
    pub callees: Vec<CalleeItem>,
}

/// Decode one ARM64 branch instruction word into (target, kind, mnemonic).
/// `kind` is "Call" for BL, "Jump" for everything else.
/// Returns None if the word is not a recognized branch.
pub fn decode_arm64_branch_insn(
    word: u32,
    from_addr: u64,
) -> Option<(u64, &'static str, &'static str)> {
    // BL
    if (word & 0xFC00_0000) == 0x9400_0000 {
        let imm26 = word & 0x03FF_FFFF;
        let offset = if (imm26 & 0x0200_0000) != 0 {
            ((imm26 as i64) | !0x03FF_FFFF) << 2
        } else {
            (imm26 as i64) << 2
        };
        let to_addr = (from_addr as i64).wrapping_add(offset) as u64;
        return Some((to_addr, "Call", "bl"));
    }
    // B
    if (word & 0xFC00_0000) == 0x1400_0000 {
        let imm26 = word & 0x03FF_FFFF;
        let offset = if (imm26 & 0x0200_0000) != 0 {
            ((imm26 as i64) | !0x03FF_FFFF) << 2
        } else {
            (imm26 as i64) << 2
        };
        let to_addr = (from_addr as i64).wrapping_add(offset) as u64;
        return Some((to_addr, "Jump", "b"));
    }
    // B.cond
    if (word & 0xFF00_0010) == 0x5400_0000 {
        let imm19 = (word >> 5) & 0x0007_FFFF;
        let offset = if (imm19 & 0x0004_0000) != 0 {
            ((imm19 as i64) | !0x0007_FFFF) << 2
        } else {
            (imm19 as i64) << 2
        };
        let to_addr = (from_addr as i64).wrapping_add(offset) as u64;
        return Some((to_addr, "Jump", "b.cond"));
    }
    // CBZ / CBNZ
    if (word & 0x7E00_0000) == 0x3400_0000 {
        let imm19 = (word >> 5) & 0x0007_FFFF;
        let offset = if (imm19 & 0x0004_0000) != 0 {
            ((imm19 as i64) | !0x0007_FFFF) << 2
        } else {
            (imm19 as i64) << 2
        };
        let to_addr = (from_addr as i64).wrapping_add(offset) as u64;
        let mnem = if (word & 0x0100_0000) != 0 {
            "cbnz"
        } else {
            "cbz"
        };
        return Some((to_addr, "Jump", mnem));
    }
    // TBZ / TBNZ
    if (word & 0x7E00_0000) == 0x3600_0000 {
        let imm14 = (word >> 5) & 0x0000_3FFF;
        let offset = if (imm14 & 0x0000_2000) != 0 {
            ((imm14 as i64) | !0x3FFF) << 2
        } else {
            (imm14 as i64) << 2
        };
        let to_addr = (from_addr as i64).wrapping_add(offset) as u64;
        let mnem = if (word & 0x0100_0000) != 0 {
            "tbnz"
        } else {
            "tbz"
        };
        return Some((to_addr, "Jump", mnem));
    }
    None
}

/// Linkers make one or two stubs per function; a crafted file can make thousands,
/// and each costs a pass over the code.
const MAX_OWN_STUBS: usize = 8;

/// True once per megabyte of a scan, when the request it runs for should end.
fn stop_scan(at: usize) -> bool {
    at & 0xf_ffff < 8 && crate::request::stopped()
}

/// What refers to `target_vaddr`. A library calls its own exported functions
/// through an import stub, so for one of those the calls to its stubs count
/// too; such an item keeps the stub as its `to_address`. Cancellable: a stopped
/// scan is an error, never a short list.
pub fn find_callers_to(ctx: &ElfContext, target_vaddr: u64) -> Result<Vec<XRefItem>, String> {
    let mut refs = refs_to(ctx, target_vaddr);
    for stub in own_stubs(ctx, target_vaddr) {
        crate::request::check()?;
        refs.extend(refs_to(ctx, stub));
    }
    crate::request::check()?;
    refs.sort_by_key(|r| r.from_address);
    Ok(refs)
}

/// The import stubs that lead back to the function this library exports at `address`.
fn own_stubs(ctx: &ElfContext, address: u64) -> Vec<u64> {
    let facts = crate::xref_index::facts(ctx);
    facts
        .stubs
        .get(&(address & facts.mask))
        .cloned()
        .unwrap_or_default()
}

/// Symbol bounds and import stubs of an image: the same for every question,
/// so they are read once (`xref_index::facts`).
pub(crate) fn image_facts(ctx: &ElfContext) -> crate::xref_index::ImageFacts {
    use object::{Object, ObjectSymbol};
    let Ok(obj) = object::File::parse(&*ctx.raw) else {
        return crate::xref_index::ImageFacts::default();
    };
    // A Thumb function's symbol has the low bit set.
    let mask = if obj.architecture() == object::Architecture::Arm {
        !1
    } else {
        !0
    };
    // Symbol bounds for naming callers (binary search)
    let mut symbols: Vec<(u64, u64, String)> = obj
        .symbols()
        .chain(obj.dynamic_symbols())
        .filter_map(|sym| {
            let name = sym.name().ok().filter(|name| !name.is_empty())?;
            (sym.size() > 0).then(|| {
                (
                    sym.address(),
                    sym.address().saturating_add(sym.size()),
                    name.to_string(),
                )
            })
        })
        .collect();
    symbols.sort_by_key(|s| s.0);
    // Exported definitions by name, for the stubs that lead back to them.
    let mut defined: HashMap<&str, Vec<u64>> = HashMap::new();
    for sym in obj.dynamic_symbols().filter(|s| s.is_definition()) {
        if let Ok(name) = sym.name() {
            if !name.is_empty() {
                defined.entry(name).or_default().push(sym.address() & mask);
            }
        }
    }
    let mut stubs: HashMap<u64, Vec<u64>> = HashMap::new();
    let x86 = crate::ghidra::x86_plt_stubs(&obj);
    let all = ctx
        .plt_stubs()
        .chain(x86.iter().map(|(stub, name)| (*stub, name.as_str())));
    for (stub, name) in all {
        for address in defined.get(name).into_iter().flatten() {
            if stub != 0 && stub & mask != *address {
                stubs.entry(*address).or_default().push(stub);
            }
        }
    }
    for list in stubs.values_mut() {
        list.sort_unstable();
        list.dedup();
        list.truncate(MAX_OWN_STUBS);
    }
    crate::xref_index::ImageFacts {
        symbols,
        stubs,
        mask,
    }
}

/// On-demand targeted XREF scanner:
/// Only finds callers to `target_vaddr`.
/// Allocates ZERO memory for unrelated instructions in massive binaries like Chrome.
fn refs_to(ctx: &ElfContext, target_vaddr: u64) -> Vec<XRefItem> {
    let mut refs = Vec::new();
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);

    let obj_file = match object::File::parse(&*ctx.raw) {
        Ok(f) => f,
        Err(_) => return refs,
    };

    use object::{Object, ObjectSection, ObjectSegment};

    let facts = crate::xref_index::facts(ctx);
    let sym_table = &facts.symbols;
    let find_caller = |addr: u64| -> Option<String> {
        match sym_table.binary_search_by(|(start, end, _)| {
            if addr < *start {
                std::cmp::Ordering::Greater
            } else if addr >= *end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        }) {
            Ok(idx) => Some(sym_table[idx].2.clone()),
            // Not in the file's own table: a function that was recovered,
            // registered with Java, or is only known to the unwind table.
            Err(_) => {
                let range = crate::decompiler::find_function_range(ctx, addr);
                let known = ctx.syms_map.contains_key(&range.start)
                    || crate::discovery::fde_bounds_for(ctx, addr).is_some();
                known.then_some(range.name)
            }
        }
    };

    let exec_regions = code_regions(&obj_file);

    // Classify the target by section: a string lives in .rodata even when the
    // linker folded .rodata into a read+exec PT_LOAD, so segment flags alone
    // would call it code. Relocation and metadata sections are skipped for the
    // pointer pass — their bytes are not stored pointers.
    let mut code_ranges: Vec<(u64, u64)> = Vec::new();
    let mut data_ranges: Vec<(u64, u64)> = Vec::new();
    let mut data_regions: Vec<(u64, &[u8])> = Vec::new();
    for section in obj_file.sections() {
        let object::SectionFlags::Elf { sh_flags, .. } = section.flags() else {
            continue;
        };
        if sh_flags.0 & 0x2 == 0 || section.size() == 0 {
            continue;
        }
        if sh_flags.0 & 0x4 != 0 {
            code_ranges.push((section.address(), section.size()));
            continue;
        }
        if !matches!(
            section.kind(),
            object::SectionKind::Data
                | object::SectionKind::ReadOnlyData
                | object::SectionKind::ReadOnlyDataWithRel
                | object::SectionKind::ReadOnlyString
                | object::SectionKind::UninitializedData
                | object::SectionKind::Tls
        ) {
            continue;
        }
        data_ranges.push((section.address(), section.size()));
        if let Ok(data) = section.data() {
            if !data.is_empty() {
                data_regions.push((section.address(), data));
            }
        }
    }
    if code_ranges.is_empty() && data_ranges.is_empty() {
        // Heavily stripped images may have no usable section headers: classify
        // by program header flags instead.
        for segment in obj_file.segments() {
            if let object::SegmentFlags::Elf { p_flags, .. } = segment.flags() {
                if (p_flags.0 & 1) != 0 {
                    code_ranges.push((segment.address(), segment.size()));
                } else if (p_flags.0 & 6) != 0 {
                    data_ranges.push((segment.address(), segment.size()));
                    if let Ok(data) = segment.data() {
                        if !data.is_empty() {
                            data_regions.push((segment.address(), data));
                        }
                    }
                }
            }
        }
    }

    let in_ranges = |ranges: &[(u64, u64)], addr: u64| {
        ranges
            .iter()
            .any(|(base, size)| addr >= *base && addr < base.saturating_add(*size))
    };

    // False-positive filtering: the branch scanners below decode EVERY aligned
    // word of every executable segment, including literal pools and padding
    // embedded in .text. A data word that happens to look like `bl <target>` is
    // not a real caller, so branch callers are only collected when the target
    // really is code.
    let target_in_exec = in_ranges(&code_ranges, target_vaddr);
    if !target_in_exec {
        // A string or global: there are no branches to it, so collect the
        // instructions and pointer words that address it instead of returning
        // an empty answer.
        if !in_ranges(&data_ranges, target_vaddr) {
            return refs;
        }
        collect_data_refs(
            &obj_file,
            &exec_regions,
            &data_regions,
            e_machine,
            target_vaddr,
            &find_caller,
            &mut refs,
        );
        refs.sort_by(|a, b| {
            a.from_address
                .cmp(&b.from_address)
                .then_with(|| a.kind.cmp(&b.kind))
        });
        refs.dedup_by(|a, b| a.from_address == b.from_address && a.kind == b.kind);
        return refs;
    }

    // The index answers once it exists for these bytes; building it is one
    // pass over the code, the cost of a single scan.
    let index = crate::xref_index::for_image(ctx, || {
        crate::xref_index::XrefIndex::build(e_machine, &exec_regions)
    });
    let key = crate::xref_index::key_of(e_machine, target_vaddr);
    match index {
        Some(index) => index.visit(key, &mut |from, to, kind, mnem| {
            refs.push(XRefItem {
                from_address: from,
                to_address: to,
                kind: kind.to_string(),
                instruction: mnem.render(to),
                caller_func: find_caller(from),
            });
        }),
        None => {
            for (sec_vaddr, data) in exec_regions {
                let mut seen_from = std::collections::HashSet::new();
                visit_branches(e_machine, sec_vaddr, data, &mut |from, to, kind, mnem| {
                    if crate::xref_index::key_of(e_machine, to) == key
                        && (e_machine != 40 || seen_from.insert(from))
                    {
                        refs.push(XRefItem {
                            from_address: from,
                            to_address: to,
                            kind: kind.to_string(),
                            instruction: mnem.render(to),
                            caller_func: find_caller(from),
                        });
                    }
                });
            }
        }
    }

    refs
}

/// How a branch writes its instruction: a fixed mnemonic and its target, or
/// (x86) the mnemonic and operands the decoder printed.
#[derive(Clone, Copy)]
pub(crate) enum Mnemonic<'a> {
    Fixed(&'static str),
    Text(&'a str, &'a str),
}

impl Mnemonic<'_> {
    pub(crate) fn render(&self, to: u64) -> String {
        match self {
            Mnemonic::Fixed(mnem) => format!("{:<7} #0x{:x}", mnem, to),
            Mnemonic::Text(mnem, operands) => format!("{mnem:<7} {operands}"),
        }
    }
}

/// Every direct branch and call in one executable region, in address order
/// per pass: `(from, to, kind, mnemonic)`. The scanner for one target and the
/// index are both built on this, so they find the same references.
pub(crate) fn visit_branches(
    e_machine: u32,
    sec_vaddr: u64,
    data: &[u8],
    visit: &mut dyn FnMut(u64, u64, &'static str, Mnemonic<'_>),
) {
    if e_machine == 183 {
        // Fast direct 4-byte ARM64 hardware decoding
        let mut i = 0;
        while i + 4 <= data.len() {
            if stop_scan(i) {
                break;
            }
            let word = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
            let from_addr = sec_vaddr + i as u64;
            // Skip obvious padding/zero words — never valid branches.
            if word != 0 {
                if let Some((to_addr, kind, mnem)) = decode_arm64_branch_insn(word, from_addr) {
                    visit(from_addr, to_addr, kind, Mnemonic::Fixed(mnem));
                }
            }
            i += 4;
        }
    } else if e_machine == 40 {
        // Direct ARM32 + Thumb-2 hardware decoding (never stops on literal pools)
        // Thumb-2 32-bit BL / BLX scan (2-byte aligned)
        let mut i = 0usize;
        while i + 4 <= data.len() {
            if stop_scan(i) {
                break;
            }
            let hw1 = u16::from_le_bytes(data[i..i + 2].try_into().unwrap());
            let hw2 = u16::from_le_bytes(data[i + 2..i + 4].try_into().unwrap());
            if (hw1 & 0xF800) == 0xF000 && (hw2 & 0xC000) == 0xC000 {
                let from_addr = sec_vaddr + i as u64;
                let s = ((hw1 >> 10) & 1) as i64;
                let imm10 = (hw1 & 0x03FF) as i64;
                let j1 = ((hw2 >> 13) & 1) as i64;
                let j2 = ((hw2 >> 11) & 1) as i64;
                let i1 = (!(j1 ^ s)) & 1;
                let i2 = (!(j2 ^ s)) & 1;
                let imm11 = (hw2 & 0x07FF) as i64;
                let is_bl = (hw2 & 0x1000) != 0;
                let mut imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
                if s != 0 {
                    imm |= !0x01FF_FFFF;
                }
                let to_addr = if is_bl {
                    (from_addr + 4).wrapping_add(imm as u64)
                } else {
                    ((from_addr + 4) & !3).wrapping_add((imm & !3) as u64)
                };
                let mnem = if is_bl { "bl" } else { "blx" };
                visit(from_addr, to_addr, "Call", Mnemonic::Fixed(mnem));
            }
            i += 2;
        }
        // ARM32 32-bit BL / BLX scan (4-byte aligned)
        let mut j = 0usize;
        while j + 4 <= data.len() {
            if stop_scan(j) {
                break;
            }
            let word = u32::from_le_bytes(data[j..j + 4].try_into().unwrap());
            let from_addr = sec_vaddr + j as u64;
            let is_arm_bl =
                (word & 0x0F00_0000) == 0x0B00_0000 && (word & 0xF000_0000) != 0xF000_0000;
            let is_arm_blx = (word & 0xFE00_0000) == 0xFA00_0000;
            if is_arm_bl || is_arm_blx {
                let mut imm24 = (word & 0x00FF_FFFF) as i64;
                if (imm24 & 0x0080_0000) != 0 {
                    imm24 |= !0x00FF_FFFF;
                }
                let h = if is_arm_blx {
                    (((word >> 24) & 1) as i64) << 1
                } else {
                    0
                };
                let to_addr = (from_addr + 8).wrapping_add(((imm24 << 2) | h) as u64);
                let mnem = if is_arm_bl { "bl" } else { "blx" };
                visit(from_addr, to_addr, "Call", Mnemonic::Fixed(mnem));
            }
            j += 4;
        }
    } else {
        crate::discovery::sweep_x86(
            e_machine,
            sec_vaddr,
            data,
            &mut |from_address, _, mnemonic, operands| {
                // A jump to a function start is a tail call, as `b` is on AArch64.
                let kind = match mnemonic {
                    "call" => "Call",
                    _ if mnemonic.starts_with('j') => "Jump",
                    _ => return,
                };
                if let Some(to) = crate::discovery::immediate_target(operands) {
                    visit(from_address, to, kind, Mnemonic::Text(mnemonic, operands));
                }
            },
        );
    }
}

/// Collect every reference to a data address (`target`) in `data_regions`:
/// instruction sites that materialise the address, and pointer-sized words
/// that store it (including slots filled in by a RELATIVE relocation).
fn collect_data_refs(
    obj_file: &object::File<'_>,
    exec_regions: &[(u64, &[u8])],
    data_regions: &[(u64, &[u8])],
    e_machine: u32,
    target: u64,
    find_caller: &dyn Fn(u64) -> Option<String>,
    refs: &mut Vec<XRefItem>,
) {
    use object::{Object, ObjectSection};

    // Literal-pool words live in .text, so ARM32 `ldr rn, [pc, #off]` resolves
    // through the executable regions.
    let read_word = |addr: u64| -> Option<u32> {
        exec_regions.iter().find_map(|(base, d)| {
            if addr >= *base && addr.saturating_add(4) <= base.saturating_add(d.len() as u64) {
                let off = (addr - base) as usize;
                Some(u32::from_le_bytes([
                    d[off],
                    d[off + 1],
                    d[off + 2],
                    d[off + 3],
                ]))
            } else {
                None
            }
        })
    };

    let mut push = |from: u64, kind: &str, instruction: String| {
        refs.push(XRefItem {
            from_address: from,
            to_address: target,
            kind: kind.to_string(),
            instruction,
            caller_func: find_caller(from),
        });
    };

    for (base, data) in exec_regions {
        for (from, _, kind, instruction) in
            code_data_refs(e_machine, *base, data, &|v| v == target, &read_word)
        {
            push(from, kind, instruction);
        }
    }

    // Pointer words stored directly in the file (REL-style binaries, or a
    // non-PIE image where the link-time value is present).
    let ptr_size = if matches!(e_machine, 183 | 62) {
        8usize
    } else {
        4usize
    };
    let mut seen: BTreeSet<(u64, &'static str)> = BTreeSet::new();
    for (base, data) in data_regions {
        let mut off = 0usize;
        while off + ptr_size <= data.len() {
            if stop_scan(off) {
                break;
            }
            let value = if ptr_size == 8 {
                u64::from_le_bytes(data[off..off + 8].try_into().unwrap())
            } else {
                u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as u64
            };
            if value == target {
                let slot = base + off as u64;
                if seen.insert((slot, "Pointer")) {
                    let mnem = if ptr_size == 8 { ".quad" } else { ".word" };
                    push(slot, "Pointer", format!("{:<7} #0x{:x}", mnem, target));
                }
            }
            off += ptr_size;
        }
    }

    // RELA binaries keep the addend in the relocation, not in the slot: a
    // R_*_RELATIVE record whose addend is the target is a pointer to it.
    let mut push_reloc = |site: u64, kind: &'static str| {
        if seen.insert((site, kind)) {
            push(site, kind, format!("{:<7} #0x{:x}", ".quad", target));
        }
    };
    for section in obj_file.sections() {
        for (offset, reloc) in section.relocations() {
            if reloc.addend() as u64 == target && target != 0 {
                push_reloc(section.address().saturating_add(offset), "Pointer");
            }
        }
    }
    if let Some(relocs) = obj_file.dynamic_relocations() {
        for (offset, reloc) in relocs {
            if reloc.addend() as u64 == target && target != 0 {
                push_reloc(offset, "Pointer");
            }
        }
    }
}

/// The executable bytes of the image: the executable PT_LOAD segments (which
/// survive stripped or forged section headers), else `.text` and `.plt`.
pub(crate) fn code_regions<'a>(obj: &object::File<'a>) -> Vec<(u64, &'a [u8])> {
    use object::{Object, ObjectSection, ObjectSegment};
    let mut regions: Vec<(u64, &'a [u8])> = Vec::new();
    for segment in obj.segments() {
        if let object::SegmentFlags::Elf { p_flags, .. } = segment.flags() {
            if (p_flags.0 & 1) != 0 {
                if let Ok(data) = segment.data() {
                    if !data.is_empty() {
                        regions.push((segment.address(), data));
                    }
                }
            }
        }
    }
    if regions.is_empty() {
        for section in obj.sections() {
            let name = section.name().unwrap_or("");
            if name == ".text" || name == ".plt" {
                if let Ok(data) = section.data() {
                    if !data.is_empty() {
                        regions.push((section.address(), data));
                    }
                }
            }
        }
    }
    regions
}

/// One instruction (or pool word) that materialises a data address:
/// `(site, address, kind, text)`.
type DataRef = (u64, u64, &'static str, String);

/// Every site in one executable region whose address satisfies `wanted`.
fn code_data_refs(
    e_machine: u32,
    base: u64,
    data: &[u8],
    wanted: &dyn Fn(u64) -> bool,
    read_word: &dyn Fn(u64) -> Option<u32>,
) -> Vec<DataRef> {
    match e_machine {
        183 => scan_data_refs_aarch64(base, data, wanted),
        40 => {
            let mut hits = scan_data_refs_arm32(base, data, wanted, read_word);
            hits.extend(scan_pool_words_arm32(base, data, wanted));
            hits
        }
        62 => scan_data_refs_x86_64(base, data, wanted),
        _ => Vec::new(),
    }
}

/// The sites in the code that address any of the wanted data, as
/// `(site, address)`, in one pass over the executable regions. Cancellable.
pub(crate) fn data_refs_in_code(
    ctx: &ElfContext,
    wanted: &dyn Fn(u64) -> bool,
) -> Result<Vec<(u64, u64)>, String> {
    let e_machine = ctx.get_info()?.e_machine;
    let obj = object::File::parse(&ctx.raw[..]).map_err(|e| format!("Failed to parse ELF: {e}"))?;
    let regions = code_regions(&obj);
    let read_word = |addr: u64| -> Option<u32> {
        regions.iter().find_map(|(base, d)| {
            let off = addr.checked_sub(*base)? as usize;
            let word = d.get(off..off.checked_add(4)?)?;
            Some(u32::from_le_bytes(word.try_into().ok()?))
        })
    };
    let mut out = Vec::new();
    for (base, data) in &regions {
        crate::request::check()?;
        out.extend(
            code_data_refs(e_machine, *base, data, wanted, &read_word)
                .into_iter()
                .map(|(site, address, _, _)| (site, address)),
        );
    }
    crate::request::check()?;
    Ok(out)
}

/// AArch64 data addressing: `adrp` + `add`, `adrp` + `ldr`/`ldrb`/`ldrh`,
/// and `adr`. Register values are tracked for a few instructions and dropped
/// across calls, which is enough for the compiler idiom without guessing.
fn scan_data_refs_aarch64(base: u64, data: &[u8], wanted: &dyn Fn(u64) -> bool) -> Vec<DataRef> {
    const REG_TTL: u32 = 12;
    let mut out = Vec::new();
    let mut regs: HashMap<u32, (u64, u32)> = HashMap::new();
    let mut seq: u32 = 0;
    let mut i = 0usize;
    while i + 4 <= data.len() {
        if stop_scan(i) {
            break;
        }
        seq += 1;
        let word = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        let addr = base + i as u64;
        let rd = word & 0x1F;
        let rn = (word >> 5) & 0x1F;

        // ADRP Xd, label
        if (word & 0x9F00_0000) == 0x9000_0000 {
            let immlo = ((word >> 29) & 0x3) as i64;
            let immhi = ((word >> 5) & 0x7_FFFF) as i64;
            let mut imm = immhi << 2 | immlo;
            if imm & (1 << 20) != 0 {
                imm -= 1 << 21;
            }
            let page = (addr & !0xFFF) as i64;
            let value = page.wrapping_add(imm << 12) as u64;
            regs.insert(rd, (value, seq));
            i += 4;
            continue;
        }
        // ADR Xd, label
        if (word & 0x9F00_0000) == 0x1000_0000 {
            let immlo = ((word >> 29) & 0x3) as i64;
            let immhi = ((word >> 5) & 0x7_FFFF) as i64;
            let mut imm = immhi << 2 | immlo;
            if imm & (1 << 20) != 0 {
                imm -= 1 << 21;
            }
            let value = (addr as i64).wrapping_add(imm) as u64;
            if wanted(value) {
                out.push((
                    addr,
                    value,
                    "Data",
                    format!("adr     x{}, #0x{:x}", rd, value),
                ));
            }
            regs.insert(rd, (value, seq));
            i += 4;
            continue;
        }
        // ADD (immediate): add Xd, Xn, #imm{, lsl #12}
        if (word & 0x7F00_0000) == 0x1100_0000 {
            let imm12 = ((word >> 10) & 0xFFF) as u64;
            let imm = imm12 << (((word >> 22) & 1) * 12);
            match regs.get(&rn) {
                Some(&(v, _)) => {
                    let value = v.wrapping_add(imm);
                    if wanted(value) {
                        out.push((
                            addr,
                            value,
                            "Data",
                            format!("adrp+add x{}, #0x{:x}", rd, value),
                        ));
                    }
                    regs.insert(rd, (value, seq));
                }
                None => {
                    regs.remove(&rd);
                }
            }
            i += 4;
            continue;
        }
        // LDR/LDRB/LDRH/LDRSW (unsigned offset): ldr Xt, [Xn, #imm]
        if (word & 0x3B00_0000) == 0x3900_0000 && ((word >> 26) & 1) == 0 && ((word >> 22) & 3) == 1
        {
            let size = word >> 30;
            let off = (((word >> 10) & 0xFFF) as u64) << size;
            if let Some(&(v, _)) = regs.get(&rn) {
                let value = v.wrapping_add(off);
                if wanted(value) {
                    let mnem = match size {
                        0 => "ldrb",
                        1 => "ldrh",
                        _ => "ldr",
                    };
                    out.push((
                        addr,
                        value,
                        "Data",
                        format!("{:<7} [x{}, #{:#x}]", mnem, rn, off),
                    ));
                }
            }
            regs.remove(&rd);
            i += 4;
            continue;
        }
        // A call clobbers the argument registers; a return ends the function.
        if (word & 0xFC00_0000) == 0x9400_0000
            || (word & 0xFFFF_FC1F) == 0xD63F_0000
            || word == 0xD65F_03C0
        {
            regs.clear();
        }
        regs.retain(|_, (_, at)| seq.saturating_sub(*at) <= REG_TTL);
        i += 4;
    }
    out
}

/// One half of a `movw`/`movt` pair: the immediate and the site that wrote it,
/// plus the instruction sequence number it was seen at.
type HalfWrite = (Option<(u16, u64)>, u32);
/// reg -> (low half, high half)
type MovHalves = HashMap<u32, (HalfWrite, HalfWrite)>;

/// ARM32 data addressing: PC-relative literal loads (`ldr rn, [pc, #off]`,
/// A32 and Thumb) and `movw`/`movt` pairs that assemble the address. Thumb and
/// A32 are decoded in separate passes: on a shared 2-byte walk an A32 `push`
/// high halfword (`0xE92D`, a Thumb-2 opcode shape) steps over the next aligned
/// ARM instruction and the rest of the function is never decoded.
fn scan_data_refs_arm32(
    base: u64,
    data: &[u8],
    wanted: &dyn Fn(u64) -> bool,
    read_word: &dyn Fn(u64) -> Option<u32>,
) -> Vec<DataRef> {
    let mut out = scan_thumb_refs(base, data, wanted, read_word);
    out.extend(scan_a32_refs(base, data, wanted, read_word));
    out
}

/// Thumb/Thumb-2 pass: 16-bit `ldr Rt, [pc, #imm8*4]` and `adr`, 32-bit
/// `ldr.w Rt, [pc, #±imm12]`, `adr.w`, and `movw`/`movt` halves.
fn scan_thumb_refs(
    base: u64,
    data: &[u8],
    wanted: &dyn Fn(u64) -> bool,
    read_word: &dyn Fn(u64) -> Option<u32>,
) -> Vec<DataRef> {
    const HALF_TTL: u32 = 16;
    let mut out = Vec::new();
    let mut halves: MovHalves = HashMap::new();
    // register -> (signed literal-pool delta, instruction)
    let mut pc_rel: HashMap<u32, (i64, u32)> = HashMap::new();
    let mut seq: u32 = 0;
    let mut i = 0usize;
    while i + 2 <= data.len() {
        seq += 1;
        let addr = base + i as u64;
        let hw = u16::from_le_bytes([data[i], data[i + 1]]);
        halves.retain(|_, (lo, hi)| {
            seq.saturating_sub(lo.1) <= HALF_TTL && seq.saturating_sub(hi.1) <= HALF_TTL
        });
        pc_rel.retain(|_, (_, at)| seq.saturating_sub(*at) <= HALF_TTL);

        // Thumb-2 32-bit encodings: the 11101 / 11110 / 11111 halfword spaces
        if i + 4 <= data.len() && (hw >> 11) >= 0b11101 {
            let hw2 = u16::from_le_bytes([data[i + 2], data[i + 3]]);
            let class = hw & 0xFBF0;
            if class == 0xF240 || class == 0xF2C0 {
                let movt = class == 0xF2C0;
                let imm16 = (((hw & 0xF) as u32) << 12
                    | (((hw >> 10) & 1) as u32) << 11
                    | (((hw2 >> 12) & 0x7) as u32) << 8
                    | (hw2 & 0xFF) as u32) as u16;
                let rd = ((hw2 >> 8) & 0xF) as u32;
                let half = MovHalf {
                    reg: rd,
                    imm16,
                    movt,
                    addr,
                };
                if let Some(value) = record_mov_half(&mut out, &mut halves, half, wanted, seq) {
                    pc_rel.insert(rd, (i64::from(value as i32), seq));
                }
                i += 4;
                continue;
            }
            // LDR.W Rt, [pc, #±imm12]: the offset's top nibble is part of imm12,
            // so only the opcode halfword may be tested here.
            if hw == 0xF8DF || hw == 0xF85F {
                let back = hw == 0xF85F;
                let imm12 = (hw2 & 0xFFF) as u64;
                let pc = (addr + 4) & !3;
                let pool = if back {
                    pc.wrapping_sub(imm12)
                } else {
                    pc.wrapping_add(imm12)
                };
                let rt = ((hw2 >> 12) & 0xF) as u32;
                if let Some(v) = read_word(pool) {
                    if wanted(v as u64) {
                        out.push((
                            addr,
                            v as u64,
                            "Data",
                            format!(
                                "ldr.w   [pc, #{}{:x}] -> #0x{:x}",
                                if back { "-" } else { "" },
                                imm12,
                                v
                            ),
                        ));
                    }
                    pc_rel.insert(rt, (v as i32 as i64, seq));
                }
                halves.remove(&rt);
            }
            // ADR.W: add.w Rd, pc, #imm12
            if hw == 0xF20F || hw == 0xF60F {
                let imm12 = (((hw >> 10) & 1) << 11 | ((hw2 >> 12) & 0x7) << 8 | hw2 & 0xFF) as u64;
                let rd = ((hw2 >> 8) & 0xF) as u32;
                let value = ((addr + 4) & !3).wrapping_add(imm12);
                if wanted(value) {
                    out.push((
                        addr,
                        value,
                        "Data",
                        format!("adr.w   r{}, #0x{:x}", rd, value),
                    ));
                }
            }
            i += 4;
            continue;
        }

        // `add Rdn, pc`: how position-independent Thumb code makes an address,
        // after a literal load or a movw/movt pair put the distance in Rdn.
        if (hw & 0xFF78) == 0x4478 {
            let rd = u32::from(((hw >> 4) & 0x8) | (hw & 0x7));
            if let Some((delta, _)) = pc_rel.remove(&rd) {
                let value = u64::from((addr as u32).wrapping_add(4).wrapping_add(delta as u32));
                if wanted(value) {
                    out.push((
                        addr,
                        value,
                        "Data",
                        format!("add     r{rd}, pc -> #0x{value:x}"),
                    ));
                }
            }
            i += 2;
            continue;
        }

        // Thumb 16-bit literal load: ldr Rt, [pc, #imm8*4]
        if (hw & 0xF800) == 0x4800 {
            let rt = ((hw >> 8) & 0x7) as u32;
            let imm = ((hw & 0xFF) as u64) * 4;
            let pool = ((addr + 4) & !3).wrapping_add(imm);
            if let Some(v) = read_word(pool) {
                if wanted(v as u64) {
                    out.push((
                        addr,
                        v as u64,
                        "Data",
                        format!("ldr     [pc, #0x{:x}] -> #0x{:x}", imm, v),
                    ));
                }
                pc_rel.insert(rt, (v as i32 as i64, seq));
            }
            halves.remove(&rt);
            i += 2;
            continue;
        }

        // Thumb ADR: add Rd, pc, #imm8*4
        if (hw & 0xF800) == 0xA000 {
            let rd = ((hw >> 8) & 0x7) as u32;
            let imm = ((hw & 0xFF) as u64) * 4;
            let value = ((addr + 4) & !3).wrapping_add(imm);
            if wanted(value) {
                out.push((
                    addr,
                    value,
                    "Data",
                    format!("adr     r{}, #0x{:x}", rd, value),
                ));
            }
            i += 2;
            continue;
        }

        i += 2;
    }
    out
}

/// A32 (ARM mode) pass: `movw`/`movt` halves, `adr`, `add Rd, pc, Rm` after a
/// literal-pool delta, and `ldr Rt, [pc, #±imm12]`.
fn scan_a32_refs(
    base: u64,
    data: &[u8],
    wanted: &dyn Fn(u64) -> bool,
    read_word: &dyn Fn(u64) -> Option<u32>,
) -> Vec<DataRef> {
    const HALF_TTL: u32 = 16;
    let mut out = Vec::new();
    let mut halves: MovHalves = HashMap::new();
    // register -> (signed literal-pool delta, instruction)
    let mut pc_rel: HashMap<u32, (i64, u32)> = HashMap::new();
    let mut seq: u32 = 0;
    let mut i = ((4 - (base & 3)) & 3) as usize;
    while i + 4 <= data.len() {
        seq += 1;
        let addr = base + i as u64;
        let word = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        // A32 MOVW / MOVT
        let class = word & 0x0FF0_0000;
        if class == 0x0300_0000 || class == 0x0340_0000 {
            let imm16 = ((((word >> 16) & 0xF) << 12) | (word & 0xFFF)) as u16;
            let rd = (word >> 12) & 0xF;
            let half = MovHalf {
                reg: rd,
                imm16,
                movt: class == 0x0340_0000,
                addr,
            };
            if let Some(value) = record_mov_half(&mut out, &mut halves, half, wanted, seq) {
                pc_rel.insert(rd, (i64::from(value as i32), seq));
            }
            i += 4;
            continue;
        }
        // A32 ADR: add/sub Rd, pc, #imm12
        let dp_class = (word >> 16) & 0xFFF;
        if dp_class == 0x28F || dp_class == 0x24F {
            let imm = (word & 0xFFF) as u64;
            let rd = (word >> 12) & 0xF;
            let pc = addr.wrapping_add(8);
            let value = if dp_class == 0x28F {
                pc.wrapping_add(imm)
            } else {
                pc.wrapping_sub(imm)
            };
            if wanted(value) {
                out.push((
                    addr,
                    value,
                    "Data",
                    format!("adr     r{}, #0x{:x}", rd, value),
                ));
            }
            i += 4;
            continue;
        }
        // A32 add Rd, pc, Rm: Rm came from a literal pool holding a
        // PC-relative delta (PIC string addressing).
        if (word & 0x0FFF_0000) == 0x008F_0000 && (word & 0xFF0) == 0 {
            let rd = (word >> 12) & 0xF;
            let rm = word & 0xF;
            if let Some((delta, _)) = pc_rel.get(&rm) {
                let value = (addr as i64 + 8).wrapping_add(*delta);
                if wanted(value as u64) {
                    out.push((
                        addr,
                        value as u64,
                        "Data",
                        format!("ldr+add r{}, pc, r{} -> #0x{:x}", rd, rm, value),
                    ));
                }
            }
            i += 4;
            continue;
        }
        // A32 LDR Rt, [pc, #±imm12]
        if (word & 0x0C00_0000) == 0x0400_0000
            && (word & 0x0200_0000) == 0
            && (word & 0x0100_0000) != 0
            && (word & 0x0040_0000) == 0
            && (word & 0x0020_0000) == 0
            && (word & 0x0010_0000) != 0
            && ((word >> 16) & 0xF) == 15
        {
            let imm12 = (word & 0xFFF) as u64;
            let pool = if (word & 0x0080_0000) != 0 {
                addr.wrapping_add(8).wrapping_add(imm12)
            } else {
                addr.wrapping_add(8).wrapping_sub(imm12)
            };
            let rt = (word >> 12) & 0xF;
            if let Some(v) = read_word(pool) {
                if wanted(v as u64) {
                    out.push((
                        addr,
                        v as u64,
                        "Data",
                        format!("ldr     [pc, #0x{:x}] -> #0x{:x}", imm12, v),
                    ));
                }
                pc_rel.insert(rt, (v as i32 as i64, seq));
            }
            halves.remove(&rt);
        }
        halves.retain(|_, (lo, hi)| {
            seq.saturating_sub(lo.1) <= HALF_TTL && seq.saturating_sub(hi.1) <= HALF_TTL
        });
        pc_rel.retain(|_, (_, at)| seq.saturating_sub(*at) <= HALF_TTL);
        i += 4;
    }
    out
}

/// 4-byte aligned words inside executable segments that hold `target` verbatim.
/// ARM32 compilers park 32-bit address literals in `.text` right after a basic
/// block, so the pool word is a reference site on its own even when no single
/// instruction decode reaches it.
fn scan_pool_words_arm32(base: u64, data: &[u8], wanted: &dyn Fn(u64) -> bool) -> Vec<DataRef> {
    let mut out = Vec::new();
    let mut i = ((4 - (base & 3)) & 3) as usize;
    while i + 4 <= data.len() {
        if stop_scan(i) {
            break;
        }
        let word = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        if wanted(u64::from(word)) {
            out.push((
                base + i as u64,
                u64::from(word),
                "Pointer",
                format!(".word   #0x{word:08x}"),
            ));
        }
        i += 4;
    }
    out
}

/// One `movw` or `movt` write: the register it half-fills, the immediate, which
/// half it is, and the site that issued it.
struct MovHalf {
    reg: u32,
    imm16: u16,
    movt: bool,
    addr: u64,
}

fn record_mov_half(
    out: &mut Vec<DataRef>,
    halves: &mut MovHalves,
    half: MovHalf,
    wanted: &dyn Fn(u64) -> bool,
    seq: u32,
) -> Option<u32> {
    let MovHalf {
        reg,
        imm16,
        movt,
        addr,
    } = half;
    let entry = halves.entry(reg).or_insert(((None, seq), (None, seq)));
    if movt {
        entry.1 = (Some((imm16, addr)), seq);
    } else {
        entry.0 = (Some((imm16, addr)), seq);
    }
    let (lo, hi) = *entry;
    if let (Some((lo, _)), Some((hi, _))) = (lo.0, hi.0) {
        let value = ((hi as u32) << 16) | lo as u32;
        if wanted(u64::from(value)) {
            out.push((
                addr,
                u64::from(value),
                "Data",
                format!("movw/movt #0x{value:x}"),
            ));
        }
        halves.remove(&reg);
        return Some(value);
    }
    None
}

/// x86-64 RIP-relative data addressing: `lea r64, [rip + disp]` and
/// `mov r64, [rip + disp]`.
fn scan_data_refs_x86_64(base: u64, data: &[u8], wanted: &dyn Fn(u64) -> bool) -> Vec<DataRef> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 7 <= data.len() {
        if stop_scan(i) {
            break;
        }
        if data[i] == 0x48
            && (data[i + 1] == 0x8D || data[i + 1] == 0x8B)
            && (data[i + 2] & 0xC7) == 0x05
        {
            let addr = base + i as u64;
            let disp =
                i32::from_le_bytes([data[i + 3], data[i + 4], data[i + 5], data[i + 6]]) as i64;
            let ea = (addr as i64).wrapping_add(7).wrapping_add(disp) as u64;
            if wanted(ea) {
                let reg = ((data[i + 2] >> 3) & 7) + 8;
                let mnem = if data[i + 1] == 0x8D { "lea" } else { "mov" };
                out.push((
                    addr,
                    ea,
                    "Data",
                    format!("{:<7} r{}, [rip + {:#x}]", mnem, reg, disp),
                ));
            }
            i += 7;
            continue;
        }
        i += 1;
    }
    out
}

/// Extracts the Call Hierarchy (Callers & Callees) for a specific function on demand
/// Of the function `address` lies in, which need not be its first instruction.
pub fn get_hierarchy(ctx: &ElfContext, address: u64) -> Result<CallHierarchy, String> {
    let fn_range = crate::decompiler::find_function_range(ctx, address);
    Ok(CallHierarchy {
        function_address: fn_range.start,
        function_name: fn_range.name,
        callers: find_callers_to(ctx, fn_range.start)?,
        callees: callees(ctx, address),
    })
}

/// What the function at `address` calls, by address: functions, import stubs
/// and (at address 0) JNI table slots.
pub fn callees(ctx: &ElfContext, address: u64) -> Vec<CalleeItem> {
    let fn_range = crate::decompiler::find_function_range(ctx, address);
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let mut callees_map: HashMap<(u64, String), (String, String, usize)> = HashMap::new();

    if let Some(offset) = ctx.vaddr_to_offset(fn_range.start) {
        let max_bytes = (fn_range.size as usize).min(ctx.raw.len().saturating_sub(offset as usize));
        let slice = &ctx.raw[offset as usize..offset as usize + max_bytes];
        if let Ok(insns) = disassemble(
            slice,
            fn_range.start,
            max_bytes as u64,
            e_machine,
            fn_range.thumb,
        ) {
            let mut jni_regs: HashMap<String, &'static str> = HashMap::new();
            let mut jni_version_arg: Option<u64> = None;
            for ins in insns.data {
                let mnem = ins.mnemonic.as_str();
                let ops = ins.op_str.as_str();

                if let Some(state) =
                    crate::disasm::jni_version_arg_write(e_machine, mnem, ops, jni_version_arg)
                {
                    jni_version_arg = state;
                }

                let imm_target = if matches!(mnem, "bl" | "blx" | "call") {
                    parse_imm_addr(ops)
                } else {
                    None
                };

                if mnem == "ldr" {
                    if let Some(start_b) = ops.find('[') {
                        if let Some(end_b) = ops.find(']') {
                            let inside = &ops[start_b + 1..end_b];
                            let parts: Vec<&str> = inside.split(',').map(|s| s.trim()).collect();
                            if parts.len() == 2 {
                                let base_reg = parts[0].to_lowercase();
                                if base_reg != "sp" && base_reg != "x29" {
                                    let imm_str = parts[1].trim_start_matches('#');
                                    let off_opt =
                                        if imm_str.starts_with("0x") || imm_str.starts_with("0X") {
                                            u64::from_str_radix(&imm_str[2..], 16).ok()
                                        } else {
                                            imm_str.parse::<u64>().ok()
                                        };
                                    if let Some(off) = off_opt {
                                        if let Some(jni_fn) =
                                            crate::jni_resolver::resolve_jni_offset(
                                                off,
                                                e_machine == 183,
                                            )
                                        {
                                            let dst_reg = ops
                                                .split(',')
                                                .next()
                                                .unwrap_or("")
                                                .trim()
                                                .to_lowercase();
                                            jni_regs.insert(dst_reg, jni_fn);
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else if let Some(target) = imm_target {
                    let name = ctx
                        .syms_map
                        .get(&target)
                        .map(|s| s.sym.clone())
                        .unwrap_or_else(|| format!("sub_{:08X}", target));
                    let entry = callees_map.entry((target, name.clone())).or_insert((
                        name,
                        format!("{} {}", mnem, ops),
                        0,
                    ));
                    entry.2 += 1;
                } else if matches!(mnem, "blr" | "br" | "blx" | "call") {
                    // ARM loads the slot into a register first; x86 calls
                    // through the memory operand directly.
                    let jni_fn = jni_regs
                        .get(&ops.trim().to_lowercase())
                        .copied()
                        .or_else(|| jni_slot_operand(ops, matches!(e_machine, 62 | 183)));
                    if let Some(jni_fn) = jni_fn {
                        // Slot 0x30 (64-bit) / 0x18 (32-bit) is both
                        // `JNIEnv->FindClass` and `JavaVM->GetEnv`; the JNI
                        // version in argument 3 says it is the latter.
                        let is_vm_get_env = jni_fn == "FindClass"
                            && jni_version_arg.is_some_and(crate::disasm::is_jni_version);
                        let name = if is_vm_get_env {
                            "JavaVM: GetEnv".to_string()
                        } else {
                            format!("JNI: {}", jni_fn)
                        };
                        let entry = callees_map.entry((0, name.clone())).or_insert((
                            name,
                            format!("{} {}", mnem, ops),
                            0,
                        ));
                        entry.2 += 1;
                    }
                }

                // Argument registers are caller-saved, so the version does not
                // survive a call.
                if matches!(mnem, "bl" | "blr" | "blx" | "call" | "svc") {
                    jni_version_arg = None;
                }
            }
        }
    }

    let mut callees: Vec<CalleeItem> = callees_map
        .into_iter()
        .map(|((addr, _), (name, insn, count))| CalleeItem {
            target_address: addr,
            target_name: name,
            instruction: insn,
            call_count: count,
        })
        .collect();
    callees.sort_by_key(|c| (c.target_address, c.target_name.clone()));
    callees
}

/// The JNI table slot an x86 branch calls through, e.g.
/// `call qword ptr [rax + 0x30]`. `None` for anything that is not a
/// bracketed `[reg + imm]` reference, including RIP-relative PLT calls.
fn jni_slot_operand(ops: &str, is_64: bool) -> Option<&'static str> {
    let inside = ops.get(ops.find('[')? + 1..ops.find(']')?)?;
    let (base, off) = inside.split_once('+')?;
    if base.trim().eq_ignore_ascii_case("rip") {
        return None;
    }
    crate::jni_resolver::resolve_jni_offset(parse_imm_addr(off)?, is_64)
}

/// The address a call or branch names in its operands.
pub(crate) fn parse_call_target(operands: &str) -> Option<u64> {
    parse_imm_addr(operands)
}

fn parse_imm_addr(s: &str) -> Option<u64> {
    for part in s.split(',') {
        let trimmed = part.trim().trim_start_matches('#');
        if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
            if let Ok(addr) = u64::from_str_radix(&trimmed[2..], 16) {
                return Some(addr);
            }
        } else if let Ok(addr) = u64::from_str_radix(trimmed, 16) {
            if addr > 0x1000 {
                return Some(addr);
            }
        }
    }
    None
}

/// One branch on the static path from a function entry to a target offset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionPoint {
    /// Address of the branch instruction that makes the decision.
    pub address: u64,
    /// Condition plus branch, e.g. `cmp w8, #1; b.ne #0x6bc98`.
    pub instruction: String,
    /// `TRUE`, `FALSE`, `case N` or `default`.
    pub edge: String,
    /// The block this edge leads to.
    pub target_address: u64,
}

/// Static decision-point path to a virtual address inside one function.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathToOffset {
    pub target_address: u64,
    pub function_address: u64,
    pub function_name: String,
    /// Start of the basic block that contains `target_address`.
    pub block_address: u64,
    /// `target_address - function_address`.
    pub function_offset: u64,
    pub decision_points: Vec<DecisionPoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathEdge {
    True,
    False,
    Case(usize),
    Default,
    Fallthrough,
    Unconditional,
}

impl PathEdge {
    fn label(self) -> String {
        match self {
            PathEdge::True => "TRUE".to_string(),
            PathEdge::False => "FALSE".to_string(),
            PathEdge::Case(n) => format!("case {}", n),
            PathEdge::Default => "default".to_string(),
            PathEdge::Fallthrough => "fallthrough".to_string(),
            PathEdge::Unconditional => "unconditional".to_string(),
        }
    }

    fn is_decision(self) -> bool {
        matches!(
            self,
            PathEdge::True | PathEdge::False | PathEdge::Case(_) | PathEdge::Default
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathTerm {
    Return,
    Indirect,
    Call,
    Unconditional,
    Conditional,
    Other,
}

/// Classify a block terminator across AArch64, ARM32 and x86-64.
fn path_term(mnemonic: &str, op_str: &str) -> PathTerm {
    let m = mnemonic.trim().to_ascii_lowercase();
    let base = m.split('.').next().unwrap_or(m.as_str());
    match base {
        "ret" | "eret" | "retaa" | "retab" | "eretaa" | "eretab" => PathTerm::Return,
        "br" | "braa" | "braaz" | "brab" | "brabz" | "brx" => PathTerm::Indirect,
        "bx" => {
            if op_str.trim().eq_ignore_ascii_case("lr") {
                PathTerm::Return
            } else {
                PathTerm::Indirect
            }
        }
        "bl" | "blx" | "blr" | "blraa" | "call" | "callq" => PathTerm::Call,
        "cbz" | "cbnz" | "tbz" | "tbnz" => PathTerm::Conditional,
        "b" => {
            if m == "b" || m == "b.w" || m == "b.n" {
                PathTerm::Unconditional
            } else {
                // `b.eq`, `b.ne`, ...
                PathTerm::Conditional
            }
        }
        "jmp" => PathTerm::Unconditional,
        _ => {
            const ARM_CONDS: [&str; 17] = [
                "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt",
                "gt", "le", "al",
            ];
            if m.starts_with('j') {
                // x86-64 `je`, `jne`, `jae`, ... (jmp handled above).
                PathTerm::Conditional
            } else if let Some(cond) = m.strip_prefix('b') {
                if ARM_CONDS.contains(&cond) {
                    PathTerm::Conditional
                } else {
                    PathTerm::Other
                }
            } else {
                PathTerm::Other
            }
        }
    }
}

struct PathBlock {
    start: u64,
    end: u64,
    first: usize,
    last: usize,
    succs: Vec<(u64, PathEdge)>,
}

fn is_condition_setter(mnemonic: &str) -> bool {
    let m = mnemonic.trim().to_ascii_lowercase();
    matches!(
        m.as_str(),
        "cmp" | "cmn" | "tst" | "ccmp" | "ccmn" | "subs" | "ands"
    )
}

fn decision_instruction(insns: &[crate::model::CodeInsItem], block: &PathBlock) -> String {
    let last = &insns[block.last];
    let branch = format!("{} {}", last.mnemonic, last.op_str)
        .trim()
        .to_string();
    if block.last > block.first {
        let prev = &insns[block.last - 1];
        if is_condition_setter(&prev.mnemonic) {
            return format!("{} {}; {}", prev.mnemonic, prev.op_str.trim(), branch);
        }
    }
    branch
}

fn path_block_of(blocks: &[PathBlock], address: u64) -> Option<usize> {
    blocks
        .iter()
        .position(|b| address >= b.start && address < b.end)
}

/// Find the function that contains `target`, rebuild its basic-block CFG from
/// the disassembly, and walk it backwards from the entry block to report every
/// branch decision that selects the path to `target`.
pub fn path_to_offset(ctx: &ElfContext, target: u64) -> PathToOffset {
    let range = crate::decompiler::find_function_range(ctx, target);
    let func_start = range.start;
    let func_end = range.start.saturating_add(range.size);
    let mut out = PathToOffset {
        target_address: target,
        function_address: func_start,
        function_name: range.name.clone(),
        block_address: 0,
        function_offset: target.saturating_sub(func_start),
        decision_points: Vec::new(),
        error: None,
    };
    if range.size == 0 || target < func_start || target >= func_end {
        out.error = Some(format!(
            "0x{:x} is outside the function at 0x{:x} ({:#x} bytes)",
            target, func_start, range.size
        ));
        return out;
    }
    let Some(off) = ctx.vaddr_to_offset(func_start) else {
        out.error = Some(format!("0x{:x} does not map to a file offset", func_start));
        return out;
    };
    let off = off as usize;
    if off >= ctx.raw.len() {
        out.error = Some("function starts past the end of the file".to_string());
        return out;
    }
    let size = range.size.min((ctx.raw.len() - off) as u64);
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let code = match disassemble(&ctx.raw[off..], func_start, size, e_machine, range.thumb) {
        Ok(code) => code,
        Err(e) => {
            out.error = Some(format!("Disassembly error: {}", e));
            return out;
        }
    };
    let mut insns = code.data;
    let switches = crate::decompiler::function_switches(ctx, &range, &insns);
    if !switches.is_empty() {
        // Jump tables between the instructions are not code.
        let around = crate::decompiler::analysis::decode_around_tables(
            ctx,
            func_start,
            size,
            range.thumb,
            &switches,
        );
        insns = around.unwrap_or(insns);
    }
    if insns.is_empty() {
        out.error = Some("the function has no decodable instructions".to_string());
        return out;
    }
    let addr_to_idx: HashMap<u64, usize> = insns
        .iter()
        .enumerate()
        .map(|(i, ins)| (ins.address, i))
        .collect();

    // Leaders: the entry, every branch target, and the instruction after every
    // control-flow terminator (calls fall through, so they do not split).
    let mut leaders: BTreeSet<u64> = BTreeSet::new();
    leaders.insert(insns[0].address);
    for (i, ins) in insns.iter().enumerate() {
        let mut kind = path_term(&ins.mnemonic, &ins.op_str);
        if let Some(table) = switches.get(&ins.address) {
            kind = PathTerm::Indirect;
            leaders.extend(table.targets());
        }
        if kind != PathTerm::Other && kind != PathTerm::Call {
            if let Some(next) = insns.get(i + 1) {
                leaders.insert(next.address);
            }
        }
        if matches!(kind, PathTerm::Conditional | PathTerm::Unconditional) {
            if let Some(t) = parse_imm_addr(&ins.op_str) {
                if t >= func_start && t < func_end {
                    leaders.insert(t);
                }
            }
        }
    }
    let mut starts: Vec<usize> = leaders
        .iter()
        .filter_map(|a| addr_to_idx.get(a).copied())
        .collect();
    starts.sort_unstable();
    starts.dedup();

    let mut blocks: Vec<PathBlock> = Vec::with_capacity(starts.len());
    for (n, &first) in starts.iter().enumerate() {
        let last = starts
            .get(n + 1)
            .map(|&next| next.saturating_sub(1))
            .unwrap_or(insns.len() - 1);
        if last < first {
            continue;
        }
        let block_start = insns[first].address;
        let block_end = starts
            .get(n + 1)
            .map(|&next| insns[next].address)
            .unwrap_or(func_end)
            .min(func_end);
        let last_ins = &insns[last];
        let table = switches.get(&last_ins.address);
        let kind = match table {
            Some(_) => PathTerm::Indirect,
            None => path_term(&last_ins.mnemonic, &last_ins.op_str),
        };
        let fallthrough = insns
            .get(last + 1)
            .map(|i| i.address)
            .filter(|a| *a < func_end);
        let mut succs: Vec<(u64, PathEdge)> = Vec::new();
        match kind {
            PathTerm::Conditional => {
                if let Some(t) = parse_imm_addr(&last_ins.op_str) {
                    if t >= func_start && t < func_end {
                        succs.push((t, PathEdge::True));
                    }
                }
                if let Some(f) = fallthrough {
                    succs.push((f, PathEdge::False));
                }
            }
            PathTerm::Unconditional => {
                if let Some(t) = parse_imm_addr(&last_ins.op_str) {
                    if t >= func_start && t < func_end {
                        succs.push((t, PathEdge::Unconditional));
                    }
                }
            }
            PathTerm::Indirect => {
                if let Some(table) = table {
                    for (n, (_, target)) in table.cases.iter().enumerate() {
                        if *target >= func_start && *target < func_end {
                            succs.push((*target, PathEdge::Case(n)));
                        }
                    }
                    if let Some(d) = table.default_target {
                        if d >= func_start && d < func_end {
                            succs.push((d, PathEdge::Default));
                        }
                    }
                }
            }
            PathTerm::Call | PathTerm::Other => {
                if let Some(f) = fallthrough {
                    succs.push((f, PathEdge::Fallthrough));
                }
            }
            PathTerm::Return => {}
        }
        blocks.push(PathBlock {
            start: block_start,
            end: block_end.max(block_start + 4),
            first,
            last,
            succs,
        });
    }
    if blocks.is_empty() {
        out.error = Some("the CFG has no blocks".to_string());
        return out;
    }

    let target_block = match path_block_of(&blocks, target) {
        Some(b) => b,
        None => {
            out.error = Some(format!(
                "no basic block contains 0x{:x} (the target may be in data)",
                target
            ));
            return out;
        }
    };
    out.block_address = blocks[target_block].start;
    if target_block == 0 {
        return out;
    }

    // Shortest path (BFS) from the entry block to the target block.
    let mut prev: Vec<Option<(usize, PathEdge, u64)>> = vec![None; blocks.len()];
    let mut visited = vec![false; blocks.len()];
    let mut queue: VecDeque<usize> = VecDeque::new();
    visited[0] = true;
    queue.push_back(0);
    while let Some(from) = queue.pop_front() {
        if from == target_block {
            break;
        }
        for (raw, edge) in &blocks[from].succs {
            let Some(to) = path_block_of(&blocks, *raw) else {
                continue;
            };
            if !visited[to] {
                visited[to] = true;
                prev[to] = Some((from, *edge, *raw));
                queue.push_back(to);
            }
        }
    }
    if !visited[target_block] {
        out.error = Some(format!(
            "no path from the entry of {} to 0x{:x}",
            range.name, target
        ));
        return out;
    }

    let mut path: Vec<usize> = Vec::new();
    let mut cur = target_block;
    loop {
        path.push(cur);
        match prev[cur] {
            Some((from, _, _)) => cur = from,
            None => break,
        }
    }
    path.reverse();

    for pair in path.windows(2) {
        let from = pair[0];
        let to = pair[1];
        let Some((_, edge, raw_target)) = prev[to] else {
            continue;
        };
        if !edge.is_decision() {
            continue;
        }
        let block = &blocks[from];
        out.decision_points.push(DecisionPoint {
            address: insns[block.last].address,
            instruction: decision_instruction(&insns, block),
            edge: edge.label(),
            target_address: raw_target,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use object::{Object, ObjectSection, ObjectSymbol};
    use std::sync::Arc;

    fn fixture(name: &str) -> (Arc<ElfContext>, Vec<u8>) {
        let path = format!("{}/tests/fixtures/{}", env!("CARGO_MANIFEST_DIR"), name);
        let raw = std::fs::read(&path).unwrap();
        let ctx = Arc::new(ElfContext::open(&path).unwrap());
        (ctx, raw)
    }

    fn symbol(f: &object::File<'_>, name: &str) -> u64 {
        f.symbols()
            .find(|s| s.name().ok() == Some(name))
            .unwrap_or_else(|| panic!("no symbol {name}"))
            .address()
    }

    fn rodata_string(f: &object::File<'_>, needle: &str) -> u64 {
        let sec = f.section_by_name(".rodata").expect("no .rodata");
        let data = sec.data().unwrap();
        let needle = needle.as_bytes();
        let at = data
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap_or_else(|| panic!("no string {needle:?} in .rodata"));
        sec.address() + at as u64
    }

    #[test]
    fn string_xrefs_return_data_references() {
        let (ctx, raw) = fixture("string_ref_aarch64.so");
        let f = object::File::parse(&*raw).unwrap();

        // adrp x0, page ; add x0, x0, #off — the .rodata string load.
        let add_str = rodata_string(&f, "xref add string");
        let use_add = symbol(&f, "use_add");
        let refs = find_callers_to(&ctx, add_str).unwrap();
        assert_eq!(refs.len(), 1, "refs for 0x{add_str:x}: {refs:?}");
        assert_eq!(refs[0].kind, "Data");
        assert_eq!(refs[0].to_address, add_str);
        assert_eq!(refs[0].instruction, format!("adrp+add x0, #{add_str:#x}"));
        assert_eq!(refs[0].caller_func.as_deref(), Some("use_add"));
        // The adrp is the first word of use_add, so the hit is the `add` after it.
        assert_eq!(refs[0].from_address, use_add + 4);

        // adrp x8, page ; ldrb w0, [x8, #off] — the string read in place.
        let buf_str = symbol(&f, "string_ref_buf");
        let use_ldr = symbol(&f, "use_ldr");
        let refs = find_callers_to(&ctx, buf_str).unwrap();
        assert_eq!(refs.len(), 1, "refs for 0x{buf_str:x}: {refs:?}");
        assert_eq!(refs[0].kind, "Data");
        assert!(refs[0].instruction.starts_with("ldrb"), "{:?}", refs[0]);
        assert_eq!(refs[0].caller_func.as_deref(), Some("use_ldr"));
        assert_eq!(refs[0].from_address, use_ldr + 4);

        // R_AARCH64_RELATIVE addend in .data.rel.ro pointing at the string.
        let table_str = rodata_string(&f, "xref table string");
        let table = symbol(&f, "string_ref_tbl");
        let refs = find_callers_to(&ctx, table_str).unwrap();
        assert_eq!(refs.len(), 1, "refs for 0x{table_str:x}: {refs:?}");
        assert_eq!(refs[0].kind, "Pointer");
        assert_eq!(refs[0].from_address, table);
        assert_eq!(refs[0].caller_func.as_deref(), Some("string_ref_tbl"));

        // An address that belongs to no section still answers empty.
        assert!(find_callers_to(&ctx, 0xdead_0000).unwrap().is_empty());
    }

    #[test]
    fn call_hierarchy_from_inside_a_function_is_the_functions_own() {
        let (ctx, raw) = fixture("diff_v1.so");
        let f = object::File::parse(&*raw).unwrap();
        let start = symbol(&f, "diff_helper");
        let at = |address| {
            let found = get_hierarchy(&ctx, address).unwrap();
            let callers: Vec<u64> = found.callers.iter().map(|c| c.from_address).collect();
            (found.function_address, callers)
        };
        let (function, callers) = at(start);
        assert_eq!(function, start);
        assert!(!callers.is_empty());
        assert_eq!(at(start + 4), (start, callers));
    }

    #[test]
    fn call_hierarchy_separates_getenv_from_findclass() {
        for fixture_name in ["jni_sample.so", "jni_sample_arm32.so", "jni_sample_x64.so"] {
            let (ctx, raw) = fixture(fixture_name);
            let f = object::File::parse(&*raw).unwrap();
            let callees = |name: &str| -> Vec<(String, usize)> {
                get_hierarchy(&ctx, symbol(&f, name))
                    .unwrap()
                    .callees
                    .iter()
                    .map(|c| (c.target_name.clone(), c.call_count))
                    .collect()
            };

            // `JNI_OnLoad` asks `JavaVM->GetEnv(vm, &env, 0x10006)`: the
            // `FindClass` slot with the JNI version in argument 3.
            let onload = callees("JNI_OnLoad");
            assert!(
                onload.iter().any(|(n, c)| n == "JavaVM: GetEnv" && *c == 1),
                "{fixture_name} JNI_OnLoad: {onload:?}"
            );
            assert!(
                !onload.iter().any(|(n, _)| n == "JNI: FindClass"),
                "{fixture_name} JNI_OnLoad: {onload:?}"
            );

            // The same slot without a version argument is `JNIEnv->FindClass`.
            let find_class = callees("Java_elftrace_probe_findClass");
            assert!(
                find_class
                    .iter()
                    .any(|(n, c)| n == "JNI: FindClass" && *c == 1),
                "{fixture_name} findClass: {find_class:?}"
            );
            assert!(
                !find_class.iter().any(|(n, _)| n == "JavaVM: GetEnv"),
                "{fixture_name} findClass: {find_class:?}"
            );
        }
    }

    const ARM32_TEXT_ADDR: u64 = 0x1000;
    const ARM32_RODATA_ADDR: u64 = 0x2000;
    const ARM32_TEXT_OFF: usize = 0x40;
    const ARM32_RODATA_OFF: usize = 0x80;
    const ARM32_SYMTAB_OFF: usize = 0xe0;
    const ARM32_STRTAB_OFF: usize = 0x140;
    const ARM32_SHSTRTAB_OFF: usize = 0x1a0;
    const ARM32_SHOFF: usize = 0x1e0;
    /// Offset of `"VIP_REQUIRED"` inside `.rodata`.
    const ARM32_STRING_OFF: u64 = 0x54;

    fn put16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn put32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// Thumb-2 `movw`/`movt rd, #imm16` (T3/T1) as two halfwords.
    fn thumb_mov_imm(movt: bool, rd: u16, imm16: u16) -> [u16; 2] {
        let base = if movt { 0xf2c0 } else { 0xf240 };
        [
            base | ((imm16 >> 11) & 1) << 10 | (imm16 >> 12),
            ((imm16 >> 8) & 0x7) << 12 | (rd & 0xf) << 8 | (imm16 & 0xff),
        ]
    }

    /// A32 `movw`/`movt rd, #imm16` (A1/A2) as one instruction word.
    fn a32_mov_imm(movt: bool, rd: u32, imm16: u16) -> u32 {
        let base = if movt { 0xe340_0000 } else { 0xe300_0000 };
        base | (((imm16 as u32) >> 12) << 16) | (rd & 0xf) << 12 | (imm16 as u32 & 0xfff)
    }

    /// Minimal ELF32 ARM image with one `.text` holding the ARMv7/Thumb-2 ways
    /// a compiler materialises a `.rodata` string address, plus a `.rodata`
    /// holding `"VIP_REQUIRED"`:
    ///
    /// * `0x1000 thumb_movw_movt`  — Thumb-2 `movw r0, #lo` + `movt r0, #hi`
    /// * `0x100c thumb_literal_pool` — 16-bit `ldr r0, [pc, #4]`
    /// * `0x1018 a32_movw_movt`    — A32 `movw r0, #lo` + `movt r0, #hi`
    /// * `0x1024 a32_literal_pool` — A32 `ldr r0, [pc, #4]`
    /// * `0x1034 pool_only`        — a `.word` in `.text` no instruction loads
    fn arm32_fixture() -> Vec<u8> {
        let mut buf = vec![0u8; ARM32_SHOFF + 6 * 40];

        // ELF32 header
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 1; // ELFCLASS32
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        put16(&mut buf, 16, 3); // ET_DYN
        put16(&mut buf, 18, 40); // EM_ARM
        put32(&mut buf, 20, 1);
        put32(&mut buf, 24, ARM32_TEXT_ADDR as u32); // e_entry
        put32(&mut buf, 28, 0); // e_phoff
        put32(&mut buf, 32, ARM32_SHOFF as u32); // e_shoff
        put32(&mut buf, 36, 0x0500_0000); // e_flags, EABI v5
        put16(&mut buf, 40, 52); // e_ehsize
        put16(&mut buf, 42, 0); // e_phentsize
        put16(&mut buf, 44, 0); // e_phnum
        put16(&mut buf, 46, 40); // e_shentsize
        put16(&mut buf, 48, 6); // e_shnum
        put16(&mut buf, 50, 5); // e_shstrndx

        let target = (ARM32_RODATA_ADDR + ARM32_STRING_OFF) as u32;
        let text = ARM32_TEXT_OFF;
        // 0x1000: movw r0, #0x2054 ; movt r0, #0 ; bx lr
        for (i, hw) in thumb_mov_imm(false, 0, target as u16)
            .iter()
            .chain(thumb_mov_imm(true, 0, (target >> 16) as u16).iter())
            .enumerate()
        {
            put16(&mut buf, text + 2 * i, *hw);
        }
        put16(&mut buf, text + 8, 0x4770);
        put16(&mut buf, text + 10, 0xbf00);
        // 0x100c: ldr r0, [pc, #4] ; bx lr ; nop ; .word 0x2054
        put16(&mut buf, text + 0x0c, 0x4801);
        put16(&mut buf, text + 0x0e, 0x4770);
        put16(&mut buf, text + 0x10, 0xbf00);
        put16(&mut buf, text + 0x12, 0xbf00);
        put32(&mut buf, text + 0x14, target);
        // 0x1018: movw r0, #0x2054 ; movt r0, #0 ; bx lr
        put32(&mut buf, text + 0x18, a32_mov_imm(false, 0, target as u16));
        put32(
            &mut buf,
            text + 0x1c,
            a32_mov_imm(true, 0, (target >> 16) as u16),
        );
        put32(&mut buf, text + 0x20, 0xe12f_ff1e);
        // 0x1024: ldr r0, [pc, #4] ; bx lr ; nop ; .word 0x2054
        put32(&mut buf, text + 0x24, 0xe59f_0004);
        put32(&mut buf, text + 0x28, 0xe12f_ff1e);
        put32(&mut buf, text + 0x2c, 0xe1a0_0000);
        put32(&mut buf, text + 0x30, target);
        // 0x1034: bx lr ; .word 0x2054
        put32(&mut buf, text + 0x34, 0xe12f_ff1e);
        put32(&mut buf, text + 0x38, target);

        // .rodata with the string at ARM32_STRING_OFF
        let ro = ARM32_RODATA_OFF + ARM32_STRING_OFF as usize;
        buf[ro..ro + 12].copy_from_slice(b"VIP_REQUIRED");
        buf[ro + 12] = 0;

        // .symtab: null entry + the five functions
        let names = [
            ("thumb_movw_movt", 0x1000u32, 0x0c),
            ("thumb_literal_pool", 0x100c, 0x0c),
            ("a32_movw_movt", 0x1018, 0x0c),
            ("a32_literal_pool", 0x1024, 0x10),
            ("pool_only", 0x1034, 0x08),
        ];
        let mut strtab = vec![0u8];
        for (i, (name, addr, size)) in names.iter().enumerate() {
            let at = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            let sym = ARM32_SYMTAB_OFF + 16 * (i + 1);
            put32(&mut buf, sym, at);
            put32(&mut buf, sym + 4, *addr);
            put32(&mut buf, sym + 8, *size);
            buf[sym + 12] = 0x12; // STB_GLOBAL | STT_FUNC
            put16(&mut buf, sym + 14, 1); // st_shndx = .text
        }
        buf[ARM32_STRTAB_OFF..ARM32_STRTAB_OFF + strtab.len()].copy_from_slice(&strtab);
        let shstr = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0";
        buf[ARM32_SHSTRTAB_OFF..ARM32_SHSTRTAB_OFF + shstr.len()].copy_from_slice(shstr);

        let sh = |i: usize| ARM32_SHOFF + i * 40;
        // [1] .text
        put32(&mut buf, sh(1), 1); // sh_name
        put32(&mut buf, sh(1) + 4, 1); // SHT_PROGBITS
        put32(&mut buf, sh(1) + 8, 0x6); // SHF_ALLOC | SHF_EXECINSTR
        put32(&mut buf, sh(1) + 12, ARM32_TEXT_ADDR as u32);
        put32(&mut buf, sh(1) + 16, ARM32_TEXT_OFF as u32);
        put32(&mut buf, sh(1) + 20, 0x3c);
        put32(&mut buf, sh(1) + 32, 4);
        // [2] .rodata
        put32(&mut buf, sh(2), 7);
        put32(&mut buf, sh(2) + 4, 1);
        put32(&mut buf, sh(2) + 8, 0x2); // SHF_ALLOC
        put32(&mut buf, sh(2) + 12, ARM32_RODATA_ADDR as u32);
        put32(&mut buf, sh(2) + 16, ARM32_RODATA_OFF as u32);
        put32(&mut buf, sh(2) + 20, 0x60);
        put32(&mut buf, sh(2) + 32, 4);
        // [3] .symtab
        put32(&mut buf, sh(3), 15);
        put32(&mut buf, sh(3) + 4, 2); // SHT_SYMTAB
        put32(&mut buf, sh(3) + 16, ARM32_SYMTAB_OFF as u32);
        put32(&mut buf, sh(3) + 20, 16 * (names.len() as u32 + 1));
        put32(&mut buf, sh(3) + 24, 4); // sh_link -> .strtab
        put32(&mut buf, sh(3) + 28, 1); // sh_info -> first global
        put32(&mut buf, sh(3) + 32, 4);
        put32(&mut buf, sh(3) + 36, 16);
        // [4] .strtab
        put32(&mut buf, sh(4), 23);
        put32(&mut buf, sh(4) + 4, 3);
        put32(&mut buf, sh(4) + 16, ARM32_STRTAB_OFF as u32);
        put32(&mut buf, sh(4) + 20, strtab.len() as u32);
        put32(&mut buf, sh(4) + 32, 1);
        // [5] .shstrtab
        put32(&mut buf, sh(5), 31);
        put32(&mut buf, sh(5) + 4, 3);
        put32(&mut buf, sh(5) + 16, ARM32_SHSTRTAB_OFF as u32);
        put32(&mut buf, sh(5) + 20, shstr.len() as u32);
        put32(&mut buf, sh(5) + 32, 1);

        buf
    }

    #[test]
    fn arm32_string_references_resolve_to_their_function() {
        let ctx = ElfContext::from_bytes(arm32_fixture()).unwrap();
        let target = ARM32_RODATA_ADDR + ARM32_STRING_OFF;
        let refs = find_callers_to(&ctx, target).unwrap();
        let got: Vec<(u64, &str, Option<&str>)> = refs
            .iter()
            .map(|r| (r.from_address, r.kind.as_str(), r.caller_func.as_deref()))
            .collect();
        assert_eq!(
            got,
            vec![
                (0x1004, "Data", Some("thumb_movw_movt")),
                (0x100c, "Data", Some("thumb_literal_pool")),
                (0x1014, "Pointer", Some("thumb_literal_pool")),
                (0x101c, "Data", Some("a32_movw_movt")),
                (0x1024, "Data", Some("a32_literal_pool")),
                (0x1030, "Pointer", Some("a32_literal_pool")),
                (0x1038, "Pointer", Some("pool_only")),
            ],
            "refs for 0x{target:x}: {refs:#?}"
        );
    }

    #[test]
    fn arm32_scanner_covers_wide_pc_relative_forms() {
        let mut data = vec![0u8; 0x40];
        for off in [0x00usize, 0x04, 0x08, 0x10, 0x14] {
            put16(&mut data, off, 0x4770);
            put16(&mut data, off + 2, 0xbf00);
        }
        // .word 0x2054 at 0x100c, loaded by ldr.w r0, [pc, #-0x10] at 0x1018
        put32(&mut data, 0x0c, 0x2054);
        put16(&mut data, 0x18, 0xf85f);
        put16(&mut data, 0x1a, 0x0010);
        // add.w r1, pc, #8 at 0x101c -> 0x1028
        put16(&mut data, 0x1c, 0xf20f);
        put16(&mut data, 0x1e, 0x0108);
        // movw r2, #0xc54 ; movt r2, #1 -> 0x10c54 (the Thumb i bit)
        let lo = thumb_mov_imm(false, 2, 0x0c54);
        let hi = thumb_mov_imm(true, 2, 1);
        put16(&mut data, 0x20, lo[0]);
        put16(&mut data, 0x22, lo[1]);
        put16(&mut data, 0x24, hi[0]);
        put16(&mut data, 0x26, hi[1]);
        // movw r3, #0xc54 ; movt r3, #1 -> 0x10c54 (A32 imm4 half)
        put32(&mut data, 0x28, a32_mov_imm(false, 3, 0x0c54));
        put32(&mut data, 0x2c, a32_mov_imm(true, 3, 1));
        // ldr.w r0, [pc, #4] at 0x1030 -> 0x1038, a small imm12 (the top nibble
        // of the offset is imm12, not a register field)
        put16(&mut data, 0x30, 0xf8df);
        put16(&mut data, 0x32, 0x0004);
        put32(&mut data, 0x38, 0x2054);

        let read_word = |addr: u64| -> Option<u32> {
            let off = addr.checked_sub(0x1000)? as usize;
            (off + 4 <= data.len()).then(|| {
                u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
            })
        };
        let hits = scan_data_refs_arm32(0x1000, &data, &|v| v == 0x2054, &read_word);
        assert_eq!(
            hits.iter().map(|h| (h.0, h.2)).collect::<Vec<_>>(),
            vec![(0x1018, "Data"), (0x1030, "Data")],
            "{hits:?}"
        );
        let hits = scan_data_refs_arm32(0x1000, &data, &|v| v == 0x1028, &read_word);
        assert_eq!(
            hits.iter().map(|h| (h.0, h.2)).collect::<Vec<_>>(),
            vec![(0x101c, "Data")],
            "{hits:?}"
        );
        let hits = scan_data_refs_arm32(0x1000, &data, &|v| v == 0x10c54, &read_word);
        assert_eq!(
            hits.iter().map(|h| (h.0, h.2)).collect::<Vec<_>>(),
            vec![(0x1024, "Data"), (0x102c, "Data")],
            "{hits:?}"
        );
    }
}
