use crate::model::{
    CodeInsItem, ElfInfo, ElfSectionDTO, ElfSegmentDTO, FullListing, SData, SDataItem, SymsDTO,
};
use object::{Object, ObjectSection, ObjectSegment, ObjectSymbol};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// View of the relocation data used for PLT/import scanning:
/// (relocations, is_rela, plt_start, plt_regions).
type PltRelView<'a> = (&'a [u8], bool, u64, Vec<(u64, &'a [u8])>);

/// File image of the open ELF.
///
/// A private (`MAP_PRIVATE`, copy-on-write) memory map keeps the resident cost
/// to the pages actually touched, so an 80 MB `.so` no longer needs 80 MB of
/// heap before the first byte is inspected. Patches are written into the
/// mapping, which copies only those pages in memory and never reaches the file
/// on disk. An empty file falls back to an in-heap [`RawImage::Owned`] buffer.
///
/// Pinned by `tests/mapped_image_tests.rs`
/// (`elf_context_maps_and_keeps_patches_in_memory`).
pub enum RawImage {
    Owned(Vec<u8>),
    Mapped(memmap2::MmapMut),
}

impl RawImage {
    pub fn open(path: &str) -> Result<Self, String> {
        let file =
            fs::File::open(Path::new(path)).map_err(|e| format!("Failed to read file: {}", e))?;
        if file.metadata().map(|m| m.len() > 0).unwrap_or(false) {
            // SAFETY: the mapping is private (MAP_PRIVATE); all access goes through
            // this type and patched pages are overlays that are never flushed.
            if let Ok(map) = unsafe { memmap2::MmapOptions::new().map_copy(&file) } {
                return Ok(RawImage::Mapped(map));
            }
        }
        let bytes = fs::read(Path::new(path)).map_err(|e| format!("Failed to read file: {}", e))?;
        Ok(RawImage::Owned(bytes))
    }
}

impl PartialEq for RawImage {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl std::fmt::Debug for RawImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self {
            RawImage::Owned(_) => "Owned",
            RawImage::Mapped(_) => "Mapped",
        };
        write!(f, "RawImage::{}({} bytes)", kind, self.len())
    }
}

impl Clone for RawImage {
    /// Detached heap copy. Only tests clone a context; the live app never does,
    /// so this does not reintroduce the whole-file read on the hot path.
    fn clone(&self) -> Self {
        RawImage::Owned(self.to_vec())
    }
}

impl Deref for RawImage {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            RawImage::Owned(v) => v,
            RawImage::Mapped(m) => m,
        }
    }
}

impl DerefMut for RawImage {
    fn deref_mut(&mut self) -> &mut [u8] {
        match self {
            RawImage::Owned(v) => v,
            RawImage::Mapped(m) => m,
        }
    }
}

/// One reversible in-place write: what the bytes were, what they became.
/// `patched` keeps each row's own timeline, so `list_patches` shows the bytes
/// that write produced rather than whatever sits in the buffer now.
#[derive(Clone)]
pub struct UndoEntry {
    pub address: u64,
    pub original: Vec<u8>,
    pub patched: Vec<u8>,
}

struct DynamicTables<'a> {
    dynamic: &'a [u8],
    dynstr: &'a [u8],
    dynsym: &'a [u8],
    jmprel: &'a [u8],
    rela_dyn: &'a [u8],
    init_array: &'a [u8],
    init_array_va: u64,
    pltgot_va: u64,
    is_rela: bool,
    exec_segments: Vec<(u64, &'a [u8])>,
}

/// Human-readable name for an ELF `e_machine` value.
///
/// This reports what the file *is*, not what the app can decode — the
/// disassembler and decompiler say that separately when they refuse an
/// architecture.
/// The ELF `e_machine` of a parsed image, as the number the DTOs report.
pub fn machine_of(obj: &object::File<'_>) -> u32 {
    match obj.architecture() {
        object::Architecture::Arm => 40,
        object::Architecture::Aarch64 => 183,
        object::Architecture::X86_64 => 62,
        object::Architecture::I386 => 3,
        object::Architecture::Mips => 8,
        object::Architecture::PowerPc => 20,
        object::Architecture::PowerPc64 => 21,
        object::Architecture::Riscv64 | object::Architecture::Riscv32 => 243,
        _ => 0,
    }
}

pub fn arch_name(e_machine: u32) -> &'static str {
    match e_machine {
        40 => "arm",
        183 => "aarch64",
        3 => "x86",
        62 => "x86_64",
        8 => "mips",
        20 => "ppc",
        21 => "ppc64",
        243 => "riscv",
        _ => "unknown",
    }
}

fn extract_dynamic_tables<'a>(raw: &'a [u8], is_64: bool) -> DynamicTables<'a> {
    let mut out = DynamicTables {
        dynamic: &[],
        dynstr: &[],
        dynsym: &[],
        jmprel: &[],
        rela_dyn: &[],
        init_array: &[],
        init_array_va: 0,
        pltgot_va: 0,
        is_rela: is_64,
        exec_segments: Vec::new(),
    };

    let (phoff, phentsize, phnum) = if is_64 {
        if raw.len() < 64 {
            return out;
        }
        (
            u64::from_le_bytes(raw[32..40].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[54..56].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[56..58].try_into().unwrap()) as usize,
        )
    } else {
        if raw.len() < 52 {
            return out;
        }
        (
            u32::from_le_bytes(raw[28..32].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[42..44].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[44..46].try_into().unwrap()) as usize,
        )
    };

    let mut loads: Vec<(u64, usize, usize)> = Vec::new();
    for i in 0..phnum {
        let off = phoff.saturating_add(i.saturating_mul(phentsize));
        let ph = match off.checked_add(phentsize).and_then(|end| raw.get(off..end)) {
            Some(ph) => ph,
            None => break,
        };
        let (p_type, p_flags, p_offset, p_vaddr, p_filesz) = if is_64 && phentsize >= 56 {
            (
                u32::from_le_bytes(ph[0..4].try_into().unwrap()),
                u32::from_le_bytes(ph[4..8].try_into().unwrap()),
                u64::from_le_bytes(ph[8..16].try_into().unwrap()) as usize,
                u64::from_le_bytes(ph[16..24].try_into().unwrap()),
                u64::from_le_bytes(ph[32..40].try_into().unwrap()) as usize,
            )
        } else if !is_64 && phentsize >= 32 {
            (
                u32::from_le_bytes(ph[0..4].try_into().unwrap()),
                u32::from_le_bytes(ph[24..28].try_into().unwrap()),
                u32::from_le_bytes(ph[4..8].try_into().unwrap()) as usize,
                u32::from_le_bytes(ph[8..12].try_into().unwrap()) as u64,
                u32::from_le_bytes(ph[16..20].try_into().unwrap()) as usize,
            )
        } else {
            continue;
        };

        if p_type == 1 && p_filesz > 0 && p_offset < raw.len() {
            let avail = p_filesz.min(raw.len() - p_offset);
            loads.push((p_vaddr, p_offset, avail));
            if (p_flags & 1) != 0 {
                out.exec_segments
                    .push((p_vaddr, &raw[p_offset..p_offset + avail]));
            }
        } else if p_type == 2 && p_filesz > 0 && p_offset < raw.len() {
            let avail = p_filesz.min(raw.len() - p_offset);
            out.dynamic = &raw[p_offset..p_offset + avail];
        }
    }

    let va_to_off = |va: u64| -> Option<(usize, usize)> {
        for &(seg_va, seg_off, seg_sz) in &loads {
            if va >= seg_va && va < seg_va.saturating_add(seg_sz as u64) {
                let delta = (va - seg_va) as usize;
                return Some((seg_off + delta, seg_sz - delta));
            }
        }
        None
    };

    let mut dt_strtab = 0u64;
    let mut dt_strsz = 0usize;
    let mut dt_symtab = 0u64;
    let mut dt_jmprel = 0u64;
    let mut dt_pltrelsz = 0usize;
    let mut dt_pltrel = if is_64 { 7u64 } else { 17u64 };
    let mut dt_rela = 0u64;
    let mut dt_relasz = 0usize;
    let mut dt_init_array = 0u64;
    let mut dt_init_arraysz = 0usize;

    let dyn_entry_sz = if is_64 { 16 } else { 8 };
    let mut pos = 0usize;
    while pos + dyn_entry_sz <= out.dynamic.len() {
        let (tag, val) = if is_64 {
            (
                u64::from_le_bytes(out.dynamic[pos..pos + 8].try_into().unwrap()),
                u64::from_le_bytes(out.dynamic[pos + 8..pos + 16].try_into().unwrap()),
            )
        } else {
            (
                u32::from_le_bytes(out.dynamic[pos..pos + 4].try_into().unwrap()) as u64,
                u32::from_le_bytes(out.dynamic[pos + 4..pos + 8].try_into().unwrap()) as u64,
            )
        };
        pos += dyn_entry_sz;
        if tag == 0 {
            break;
        }
        match tag {
            2 => dt_pltrelsz = val as usize,
            3 => out.pltgot_va = val,
            5 => dt_strtab = val,
            6 => dt_symtab = val,
            7 => dt_rela = val,
            8 => dt_relasz = val as usize,
            10 => dt_strsz = val as usize,
            20 => dt_pltrel = val,
            23 => dt_jmprel = val,
            25 => dt_init_array = val,
            27 => dt_init_arraysz = val as usize,
            _ => {}
        }
    }

    out.is_rela = dt_pltrel == 7;
    if dt_strtab != 0 {
        if let Some((off, max_sz)) = va_to_off(dt_strtab) {
            let sz = if dt_strsz > 0 {
                dt_strsz.min(max_sz)
            } else {
                max_sz
            };
            out.dynstr = &raw[off..off + sz];
        }
    }
    if dt_symtab != 0 {
        if let Some((off, max_sz)) = va_to_off(dt_symtab) {
            let end_off = if dt_strtab > dt_symtab {
                ((dt_strtab - dt_symtab) as usize).min(max_sz)
            } else {
                max_sz
            };
            out.dynsym = &raw[off..off + end_off];
        }
    }
    if dt_jmprel != 0 && dt_pltrelsz > 0 {
        if let Some((off, max_sz)) = va_to_off(dt_jmprel) {
            let sz = dt_pltrelsz.min(max_sz);
            out.jmprel = &raw[off..off + sz];
        }
    }
    if dt_rela != 0 && dt_relasz > 0 {
        if let Some((off, max_sz)) = va_to_off(dt_rela) {
            let sz = dt_relasz.min(max_sz);
            out.rela_dyn = &raw[off..off + sz];
        }
    }
    if dt_init_array != 0 && dt_init_arraysz > 0 {
        out.init_array_va = dt_init_array;
        if let Some((off, max_sz)) = va_to_off(dt_init_array) {
            let sz = dt_init_arraysz.min(max_sz);
            out.init_array = &raw[off..off + sz];
        }
    }

    out
}

pub(crate) fn extract_elf_segments(raw: &[u8], is_64: bool) -> Vec<ElfSegmentDTO> {
    let mut out = Vec::new();
    let (phoff, phentsize, phnum) = if is_64 {
        if raw.len() < 64 {
            return out;
        }
        (
            u64::from_le_bytes(raw[32..40].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[54..56].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[56..58].try_into().unwrap()) as usize,
        )
    } else {
        if raw.len() < 52 {
            return out;
        }
        (
            u32::from_le_bytes(raw[28..32].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[42..44].try_into().unwrap()) as usize,
            u16::from_le_bytes(raw[44..46].try_into().unwrap()) as usize,
        )
    };

    for i in 0..phnum {
        let off = phoff.saturating_add(i.saturating_mul(phentsize));
        let end = match off.checked_add(phentsize) {
            Some(e) if e <= raw.len() => e,
            _ => break,
        };
        let ph = &raw[off..end];
        let (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz) = if is_64 && phentsize >= 56 {
            (
                u32::from_le_bytes(ph[0..4].try_into().unwrap()),
                u32::from_le_bytes(ph[4..8].try_into().unwrap()),
                u64::from_le_bytes(ph[8..16].try_into().unwrap()),
                u64::from_le_bytes(ph[16..24].try_into().unwrap()),
                u64::from_le_bytes(ph[32..40].try_into().unwrap()),
                u64::from_le_bytes(ph[40..48].try_into().unwrap()),
            )
        } else if !is_64 && phentsize >= 32 {
            (
                u32::from_le_bytes(ph[0..4].try_into().unwrap()),
                u32::from_le_bytes(ph[24..28].try_into().unwrap()),
                u32::from_le_bytes(ph[4..8].try_into().unwrap()) as u64,
                u32::from_le_bytes(ph[8..12].try_into().unwrap()) as u64,
                u32::from_le_bytes(ph[16..20].try_into().unwrap()) as u64,
                u32::from_le_bytes(ph[20..24].try_into().unwrap()) as u64,
            )
        } else {
            continue;
        };

        let type_name = match p_type {
            0 => "PT_NULL".to_string(),
            1 => "PT_LOAD".to_string(),
            2 => "PT_DYNAMIC".to_string(),
            3 => "PT_INTERP".to_string(),
            4 => "PT_NOTE".to_string(),
            6 => "PT_PHDR".to_string(),
            7 => "PT_TLS".to_string(),
            0x6474_e550 => "GNU_EH_FRAME".to_string(),
            0x6474_e551 => "GNU_STACK".to_string(),
            0x6474_e552 => "GNU_RELRO".to_string(),
            0x7000_0001 => "ARM_EXIDX".to_string(),
            other => format!("0x{:x}", other),
        };
        let flags = format!(
            "{}{}{}",
            if (p_flags & 4) != 0 { "R" } else { "-" },
            if (p_flags & 2) != 0 { "W" } else { "-" },
            if (p_flags & 1) != 0 { "X" } else { "-" }
        );
        out.push(ElfSegmentDTO {
            p_type: type_name,
            flags,
            vaddr: p_vaddr,
            offset: p_offset,
            filesz: p_filesz,
            memsz: p_memsz,
        });
    }
    out
}

pub struct ElfContext {
    pub path: String,
    pub raw: RawImage,
    /// Ordered by address: plugins, discovery and the Ghidra bridge iterate
    /// this map, and a `HashMap` made their output (and, where a match cap
    /// applies, the set of matches) differ from one process to the next.
    pub syms_map: BTreeMap<u64, SymsDTO>,
    /// Memoized result of `get_info()`. `get_info` re-parses the whole ELF and
    /// rebuilds the symbol/section/segment tables on every call; the UI used to
    /// trigger 4+ of these per function selection. A RwLock-backed Option makes it
    /// a one-time cost while still allowing invalidation when `syms_map` mutates
    /// (rename_function, Il2Cpp symbol injection). A OnceLock could not be reset,
    /// which previously left the UI showing stale symbol names after a rename.
    info_cache: std::sync::RwLock<Option<ElfInfo>>,
    /// Sorted (start, end, name) symbol bounds for O(log n) enclosing-symbol
    /// lookups. Built lazily on first use; invalidated together with info_cache.
    symbol_index: std::sync::RwLock<Option<Vec<(u64, u64, String)>>>,
    /// The `.eh_frame` entries, read on first use. They say where functions
    /// start and end in a library whose names are gone.
    unwind_table: std::sync::OnceLock<std::sync::Arc<Vec<crate::discovery::UnwindRow>>>,
    /// LIFO undo log pushed before every in-place patch. `undo_last` restores
    /// the original bytes. Shared by every patch path (quick, assemble,
    /// plugin, propagation, hex) so a single Undo covers all.
    undo_stack: Vec<UndoEntry>,
    /// Functions renamed this session (`rename_function`). Renames are not on
    /// the undo stack, so this is how the MCP cache tells an edited session
    /// from a clean one before it evicts it.
    renames: usize,
    /// Imported symbol name per GOT slot (relocation `r_offset`), with the PLT
    /// stub that jumps through it when the stub was decoded. Filled while the
    /// relocation tables are parsed, so a slot address can be named later
    /// without re-reading the ELF.
    got_imports: HashMap<u64, (String, Option<u64>)>,
    /// Globally unique counter set by every patch and undo. The Ghidra bridge
    /// caches its loaded image per revision, so patched bytes are never read
    /// from a stale snapshot. Values are process-unique rather than per
    /// context: session copies start with the same revision and path, and
    /// their first patches must not collide in the shared bridge cache.
    revision: u64,
    /// Globally unique edition of the symbol table, bumped whenever symbols
    /// are renamed or added (rename_function, discover_functions, Il2Cpp).
    /// The Ghidra bridge keys both its loaded image and its decompiled-text
    /// cache on this, since symbol tables are cloned per MCP session.
    symbol_epoch: AtomicU64,
    /// Content fingerprint of the image at open time. The picker's copy is
    /// content-addressed, but a file opened straight from the home folder can
    /// be rewritten between opens, so the bridge keys its image on the bytes
    /// rather than on the path.
    image_id: u64,
    /// Names and types the user gave parameters and local variables, by the
    /// function's start and the name the decompiler wrote. Applied to every
    /// listing afterwards (`decompiler::variables`).
    pub variables: crate::decompiler::variables::Variables,
    /// Recovered flattening comments by function start, with the revision they
    /// were made for.
    cff_notes: std::sync::RwLock<HashMap<u64, (u64, std::sync::Arc<BTreeMap<u64, String>>)>>,
    /// The loadable image for flattening, made once per revision.
    cff_image: std::sync::RwLock<Option<(u64, std::sync::Arc<crate::cff::run::Image>)>>,
}

/// FNV-1a over the image bytes: a cheap identity for the loaded snapshot.
fn content_id(raw: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in raw {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Process-unique values for [`ElfContext::revision`] and
/// [`ElfContext::symbol_epoch`]. Session views share a base parse, so two
/// sessions editing the same file would otherwise both call their first patch
/// revision 2 and hit the same Ghidra cache entry.
static NEXT_REVISION: AtomicU64 = AtomicU64::new(1);
static NEXT_SYMBOL_EPOCH: AtomicU64 = AtomicU64::new(1);

fn next_revision() -> u64 {
    NEXT_REVISION.fetch_add(1, Ordering::Relaxed)
}

fn next_symbol_epoch() -> u64 {
    NEXT_SYMBOL_EPOCH.fetch_add(1, Ordering::Relaxed)
}

impl ElfContext {
    /// A minimal `ElfContext` with no file backing. Use this for tests that only
    /// exercise lifter and codegen logic where the context is passed but never
    /// actually read for ELF data. Avoids requiring committed fixture binaries
    /// in CI environments that can't ship .so files alongside the source.
    ///
    /// Reads of `raw` and `syms_map` succeed but return empty data, so any
    /// test that decompiles or disassembles real code gets empty output and a
    /// vacuous pass. Do NOT use this for tests that need a real image.
    pub fn stub() -> Self {
        Self {
            path: String::from("<stub>"),
            raw: RawImage::Owned(Vec::new()),
            syms_map: BTreeMap::new(),
            info_cache: std::sync::RwLock::new(None),
            symbol_index: std::sync::RwLock::new(None),
            unwind_table: std::sync::OnceLock::new(),
            undo_stack: Vec::new(),
            renames: 0,
            got_imports: HashMap::new(),
            revision: 0,
            symbol_epoch: AtomicU64::new(0),
            image_id: 0,
            variables: Default::default(),
            cff_notes: std::sync::RwLock::new(HashMap::new()),
            cff_image: std::sync::RwLock::new(None),
        }
    }

    pub fn open(path: &str) -> Result<Self, String> {
        Self::build(path, RawImage::open(path)?)
    }

    /// The same context over bytes that are already in memory (an APK member
    /// that was never written to disk).
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, String> {
        Self::build("<memory>", RawImage::Owned(bytes))
    }

    /// A fresh, unpatched session over this parsed image: the symbol tables
    /// are cloned so a rename in one MCP client session never reaches another,
    /// and a mapped file gets its own private mapping instead of a heap copy.
    /// The undo log and renames start empty; the shared base is never edited.
    pub fn session_copy(&self) -> Result<Self, String> {
        let raw = match &self.raw {
            RawImage::Mapped(_) => match RawImage::open(&self.path) {
                Ok(map) if map.len() == self.raw.len() => map,
                // The file changed or vanished since the base was parsed; the
                // base bytes are the truth this session was opened against.
                _ => RawImage::Owned(self.raw.to_vec()),
            },
            RawImage::Owned(_) => RawImage::Owned(self.raw.to_vec()),
        };
        Ok(Self {
            path: self.path.clone(),
            raw,
            syms_map: self.syms_map.clone(),
            info_cache: std::sync::RwLock::new(None),
            symbol_index: std::sync::RwLock::new(None),
            unwind_table: self.unwind_table.clone(),
            undo_stack: Vec::new(),
            renames: 0,
            got_imports: self.got_imports.clone(),
            revision: self.revision,
            symbol_epoch: AtomicU64::new(self.symbol_epoch()),
            image_id: self.image_id,
            variables: self.variables.clone(),
            cff_notes: std::sync::RwLock::new(HashMap::new()),
            cff_image: std::sync::RwLock::new(None),
        })
    }

    /// A copy of this session as it is now, patches and renames included, to
    /// read from while this one is used and edited.
    pub fn snapshot(&self) -> Result<Self, String> {
        let mut copy = self.session_copy()?;
        if !self.undo_stack.is_empty() {
            copy.raw = RawImage::Owned(self.raw.to_vec());
        }
        Ok(copy)
    }

    fn build(path: &str, raw: RawImage) -> Result<Self, String> {
        if raw.len() < 4 || &raw[0..4] != b"\x7fELF" {
            return Err("Not a valid ELF file".to_string());
        }

        let mut syms_map = BTreeMap::new();
        let mut got_imports: HashMap<u64, (String, Option<u64>)> = HashMap::new();
        if let Ok(obj_file) = object::File::parse(&*raw) {
            let e_machine = match obj_file.architecture() {
                object::Architecture::Arm => 40,
                object::Architecture::Aarch64 => 183,
                object::Architecture::X86_64 => 62,
                object::Architecture::I386 => 3,
                _ => 0,
            };

            for sym in obj_file.dynamic_symbols() {
                if let Ok(name) = sym.name() {
                    if !name.is_empty() && !name.starts_with('$') {
                        let addr = sym.address();
                        let size = sym.size();
                        let is_thumb = if e_machine == 40 {
                            (addr & 1) != 0
                        } else {
                            false
                        };
                        let clean_addr = if e_machine == 40 { addr & !1 } else { addr };
                        let demangled = demangle_name(name);
                        let (jni_class, jni_method) = parse_jni_name(name);
                        syms_map.insert(
                            clean_addr,
                            SymsDTO {
                                sym: name.to_string(),
                                value: clean_addr,
                                size,
                                thumb: is_thumb,
                                demangled,
                                jni_class,
                                jni_method,
                                json: None,
                            },
                        );
                    }
                }
            }
            for sym in obj_file.symbols() {
                if let Ok(name) = sym.name() {
                    if !name.is_empty() && !name.starts_with('$') {
                        let addr = sym.address();
                        let size = sym.size();
                        let is_thumb = if e_machine == 40 {
                            (addr & 1) != 0
                        } else {
                            false
                        };
                        let clean_addr = if e_machine == 40 { addr & !1 } else { addr };
                        let demangled = demangle_name(name);
                        let (jni_class, jni_method) = parse_jni_name(name);
                        syms_map.entry(clean_addr).or_insert(SymsDTO {
                            sym: name.to_string(),
                            value: clean_addr,
                            size,
                            thumb: is_thumb,
                            demangled,
                            jni_class,
                            jni_method,
                            json: None,
                        });
                    }
                }
            }

            // Resolve PLT stub names so imported functions (malloc, free, strlen, __android_log_print)
            // appear with real names in Disassembly, Decompiler, and Call Hierarchy!
            // Falls back to PT_DYNAMIC + PT_LOAD when section headers are stripped/corrupted (e.g. LIAPP).
            let is_64 = matches!(
                obj_file.architecture(),
                object::Architecture::Aarch64
                    | object::Architecture::X86_64
                    | object::Architecture::Riscv64
            );
            let dyn_tables = extract_dynamic_tables(&raw, is_64);

            let plt_section = obj_file.section_by_name(".plt");
            let rela_plt_section = obj_file
                .section_by_name(".rela.plt")
                .or_else(|| obj_file.section_by_name(".rel.plt"));

            let sec_dynstr = obj_file
                .section_by_name(".dynstr")
                .and_then(|s| s.data().ok())
                .unwrap_or(&[]);
            let sec_dynsym = obj_file
                .section_by_name(".dynsym")
                .and_then(|s| s.data().ok())
                .unwrap_or(&[]);

            let dynstr_data = if sec_dynstr.len() > 1 {
                sec_dynstr
            } else {
                dyn_tables.dynstr
            };
            let dynsym_data =
                if sec_dynsym.len() > dyn_tables.dynsym.len() && sec_dynsym.len() > 256 {
                    sec_dynsym
                } else if !dyn_tables.dynsym.is_empty() {
                    dyn_tables.dynsym
                } else {
                    sec_dynsym
                };

            let (rel_data, is_rela, plt_start, plt_regions): PltRelView<'_> =
                if let (Some(plt), Some(rela_plt)) = (plt_section, rela_plt_section) {
                    let p_bytes = plt.data().unwrap_or(&[]);
                    let r_bytes = rela_plt.data().unwrap_or(&[]);
                    if p_bytes.len() > 16 && r_bytes.len() > 8 {
                        (
                            r_bytes,
                            rela_plt.name().unwrap_or("").contains("rela"),
                            plt.address(),
                            vec![(plt.address(), p_bytes)],
                        )
                    } else {
                        (
                            dyn_tables.jmprel,
                            dyn_tables.is_rela,
                            0,
                            dyn_tables.exec_segments.clone(),
                        )
                    }
                } else {
                    (
                        dyn_tables.jmprel,
                        dyn_tables.is_rela,
                        0,
                        dyn_tables.exec_segments.clone(),
                    )
                };

            if !rel_data.is_empty() && !dynstr_data.is_empty() && !dynsym_data.is_empty() {
                let (header_size, stub_size) = match e_machine {
                    183 => (32u64, 16u64), // AArch64: 32B header, 16B per stub
                    62 => (16u64, 16u64),  // x86_64: 16B header, 16B per stub
                    3 => (16u64, 16u64),   // i386: 16B header, 16B per stub
                    40 => (20u64, 12u64),  // ARM32: 20B header, 12B per stub
                    _ => (16u64, 16u64),
                };

                let get_dynsym_name = |sym_idx: usize| -> Option<String> {
                    let sym_entry_size = if is_64 { 24 } else { 16 };
                    let off = sym_idx * sym_entry_size;
                    if off + 4 <= dynsym_data.len() {
                        let st_name =
                            u32::from_le_bytes(dynsym_data[off..off + 4].try_into().ok()?) as usize;
                        if st_name < dynstr_data.len() {
                            let slice = &dynstr_data[st_name..];
                            if let Some(nul) = slice.iter().position(|&b| b == 0) {
                                return std::str::from_utf8(&slice[..nul])
                                    .ok()
                                    .map(|s| s.to_string());
                            }
                        }
                    }
                    None
                };

                // Decode .plt stubs for AArch64 and ARM32 to map each GOT slot (r_offset)
                // to its exact PLT stub address.
                let mut got_to_stub: HashMap<u64, u64> = HashMap::new();
                // Thumb veneers that branch to an ARM PLT stub; named after the
                // stub once the relocations give the stubs their import names.
                let mut thumb_thunks: Vec<(u64, u64)> = Vec::new();
                if e_machine == 183 {
                    for &(region_va, plt_bytes) in &plt_regions {
                        let mut off = 0usize;
                        while off + 12 <= plt_bytes.len() {
                            let w0 =
                                u32::from_le_bytes(plt_bytes[off..off + 4].try_into().unwrap());
                            let w1 =
                                u32::from_le_bytes(plt_bytes[off + 4..off + 8].try_into().unwrap());
                            let w2 = u32::from_le_bytes(
                                plt_bytes[off + 8..off + 12].try_into().unwrap(),
                            );
                            let w3 = if off + 16 <= plt_bytes.len() {
                                u32::from_le_bytes(
                                    plt_bytes[off + 12..off + 16].try_into().unwrap(),
                                )
                            } else {
                                0
                            };
                            if (w0 & 0x9F00_001F) == 0x9000_0010
                                && (w1 & 0xFFC0_03FF) == 0xF940_0211
                                && (w2 == 0xD61F_0220 || w3 == 0xD61F_0220)
                            {
                                let pc = region_va + off as u64;
                                let immlo = ((w0 >> 29) & 0x3) as i64;
                                let immhi = ((w0 >> 5) & 0x7_FFFF) as i64;
                                let mut imm21 = (immhi << 2) | immlo;
                                if (imm21 & (1 << 20)) != 0 {
                                    imm21 |= !0x1F_FFFF;
                                }
                                let page = ((pc & !0xFFF) as i64).wrapping_add(imm21 << 12) as u64;
                                let uimm12 = (((w1 >> 10) & 0xFFF) as u64) * 8;
                                let got_addr = page.wrapping_add(uimm12);
                                let stub_start = if off >= 4 {
                                    let prev = u32::from_le_bytes(
                                        plt_bytes[off - 4..off].try_into().unwrap(),
                                    );
                                    if prev == 0xD503_245F {
                                        pc - 4
                                    } else {
                                        pc
                                    }
                                } else {
                                    pc
                                };
                                got_to_stub.entry(got_addr).or_insert(stub_start);
                            }
                            off += 4;
                        }
                    }
                } else if e_machine == 40 {
                    // Thumb veneers live in .text, not .plt, so scan both.
                    let text_section = obj_file.section_by_name(".text");
                    let mut scan: Vec<(u64, &[u8])> =
                        plt_regions.iter().map(|&(a, b)| (a, b)).collect();
                    if let Some(text) = text_section {
                        if let Ok(bytes) = text.data() {
                            scan.push((text.address(), bytes));
                        }
                    }
                    for &(region_va, plt_bytes) in &scan {
                        let mut off = 0usize;
                        while off + 12 <= plt_bytes.len() {
                            let w0 =
                                u32::from_le_bytes(plt_bytes[off..off + 4].try_into().unwrap());
                            let w1 =
                                u32::from_le_bytes(plt_bytes[off + 4..off + 8].try_into().unwrap());
                            let w2 = u32::from_le_bytes(
                                plt_bytes[off + 8..off + 12].try_into().unwrap(),
                            );
                            if (w0 & 0xFFFF_F000) == 0xE28F_C000
                                && (w1 & 0xFFFF_F000) == 0xE28C_C000
                                && (w2 & 0xFFFF_F000) == 0xE5BC_F000
                            {
                                let pc = region_va + off as u64;
                                let imm0 = (w0 & 0xFF).rotate_right(((w0 >> 8) & 0xF) * 2) as u64;
                                let imm1 = (w1 & 0xFF).rotate_right(((w1 >> 8) & 0xF) * 2) as u64;
                                let imm2 = (w2 & 0xFFF) as u64;
                                let got_addr = (pc + 8)
                                    .wrapping_add(imm0)
                                    .wrapping_add(imm1)
                                    .wrapping_add(imm2);
                                got_to_stub.entry(got_addr).or_insert(pc);
                            } else if (w0 & 0x0000_FFF0) == 0x0000_F240
                                && (w0 >> 24) & 0xF == 0xC
                                && (w1 >> 24) & 0xF == 0xC
                                && (w2 & 0xFFFF) == 0x44FC
                                && (w2 >> 16) == 0x4760
                            {
                                // Thumb long thunk: movw r12,#lo; movt r12,#hi;
                                // add r12,pc; bx r12 — the veneer LLVM emits for
                                // a Thumb call to an import. It branches to the
                                // ARM PLT stub named for the import.
                                let pc = region_va + off as u64;
                                let h1 = (w0 & 0xFFFF) as u64;
                                let h2 = (w0 >> 16) as u64;
                                let h3 = (w1 & 0xFFFF) as u64;
                                let h4 = (w1 >> 16) as u64;
                                let lo = ((h1 & 0xF) << 12)
                                    | (((h1 >> 10) & 1) << 11)
                                    | (((h2 >> 12) & 0x7) << 8)
                                    | (h2 & 0xFF);
                                let hi = ((h3 & 0xF) << 12)
                                    | (((h3 >> 10) & 1) << 11)
                                    | (((h4 >> 12) & 0x7) << 8)
                                    | (h4 & 0xFF);
                                let add_pc = (pc + 12) & !3;
                                let target = add_pc.wrapping_add(lo).wrapping_add(hi << 16);
                                thumb_thunks.push((pc, target));
                            }
                            off += 2;
                        }
                    }
                } else if e_machine == 62 {
                    for &(region_va, plt_bytes) in &plt_regions {
                        let mut off = 0usize;
                        while off + 12 <= plt_bytes.len() {
                            if plt_bytes[off] == 0xFF
                                && plt_bytes[off + 1] == 0x25
                                && plt_bytes[off + 6] == 0x68
                                && plt_bytes[off + 11] == 0xE9
                            {
                                let pc = region_va + off as u64;
                                let disp = i32::from_le_bytes(
                                    plt_bytes[off + 2..off + 6].try_into().unwrap(),
                                ) as i64;
                                let got_addr = (pc + 6).wrapping_add(disp as u64);
                                let stub_start = if off >= 4
                                    && plt_bytes[off - 4..off] == [0xF3, 0x0F, 0x1E, 0xFA]
                                {
                                    pc - 4
                                } else {
                                    pc
                                };
                                got_to_stub.entry(got_addr).or_insert(stub_start);
                                off += 16;
                                continue;
                            }
                            off += 1;
                        }
                    }
                } else if e_machine == 3 {
                    for &(region_va, plt_bytes) in &plt_regions {
                        let mut off = 0usize;
                        while off + 12 <= plt_bytes.len() {
                            if plt_bytes[off] == 0xFF
                                && (plt_bytes[off + 1] == 0xA3 || plt_bytes[off + 1] == 0x25)
                                && plt_bytes[off + 6] == 0x68
                                && plt_bytes[off + 11] == 0xE9
                            {
                                let pc = region_va + off as u64;
                                let disp = u32::from_le_bytes(
                                    plt_bytes[off + 2..off + 6].try_into().unwrap(),
                                ) as u64;
                                let got_addr = if plt_bytes[off + 1] == 0xA3 {
                                    dyn_tables.pltgot_va.wrapping_add(disp)
                                } else {
                                    disp
                                };
                                got_to_stub.entry(got_addr).or_insert(pc);
                                off += 16;
                                continue;
                            }
                            off += 1;
                        }
                    }
                }

                let entry_size = if is_64 {
                    if is_rela {
                        24
                    } else {
                        16
                    }
                } else if is_rela {
                    12
                } else {
                    8
                };

                let count = rel_data.len() / entry_size;
                for idx in 0..count {
                    let entry = &rel_data[idx * entry_size..(idx + 1) * entry_size];
                    let r_offset = if is_64 {
                        u64::from_le_bytes(entry[0..8].try_into().unwrap_or([0; 8]))
                    } else {
                        u32::from_le_bytes(entry[0..4].try_into().unwrap_or([0; 4])) as u64
                    };
                    let sym_idx = if is_64 {
                        let r_info = u64::from_le_bytes(entry[8..16].try_into().unwrap_or([0; 8]));
                        (r_info >> 32) as usize
                    } else {
                        let r_info = u32::from_le_bytes(entry[4..8].try_into().unwrap_or([0; 4]));
                        (r_info >> 8) as usize
                    };

                    if let Some(raw_name) = get_dynsym_name(sym_idx) {
                        let clean_name = raw_name.split('@').next().unwrap_or(&raw_name);
                        if !clean_name.is_empty() {
                            let stub_addr = got_to_stub.get(&r_offset).copied().or_else(|| {
                                if plt_start > 0 {
                                    Some(plt_start + header_size + (idx as u64 * stub_size))
                                } else {
                                    None
                                }
                            });
                            got_imports
                                .entry(r_offset)
                                .or_insert_with(|| (clean_name.to_string(), stub_addr));
                            if let Some(stub_addr) = stub_addr {
                                let demangled = demangle_name(clean_name);
                                syms_map.entry(stub_addr).or_insert(SymsDTO {
                                    sym: clean_name.to_string(),
                                    value: stub_addr,
                                    size: stub_size,
                                    thumb: false,
                                    demangled,
                                    jni_class: None,
                                    jni_method: None,
                                    json: None,
                                });
                                for &(thunk, target) in &thumb_thunks {
                                    if target != stub_addr {
                                        continue;
                                    }
                                    if let Some(base) = syms_map.get(&stub_addr).cloned() {
                                        syms_map.entry(thunk).or_insert(SymsDTO {
                                            value: thunk,
                                            thumb: true,
                                            ..base
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Inject .init_array constructors from PT_DYNAMIC only when section headers are
            // stripped/corrupted (e.g. LIAPP), so normal ELFs with hundreds of C++ ctors stay clean.
            let sections_corrupted = obj_file.section_by_name(".text").is_none()
                || obj_file
                    .section_by_name(".init_array")
                    .map(|s| s.size() <= 16)
                    .unwrap_or(true);
            let ptr_sz = if is_64 { 8 } else { 4 };
            if sections_corrupted && !dyn_tables.init_array.is_empty() {
                let mut rela_addends: HashMap<u64, u64> = HashMap::new();
                if is_64 && !dyn_tables.rela_dyn.is_empty() {
                    for chunk in dyn_tables.rela_dyn.chunks_exact(24) {
                        let r_off = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                        let r_add = i64::from_le_bytes(chunk[16..24].try_into().unwrap());
                        if r_add > 0 {
                            rela_addends.insert(r_off, r_add as u64);
                        }
                    }
                }
                let n_init = dyn_tables.init_array.len() / ptr_sz;
                for idx in 0..n_init {
                    let slot_va = dyn_tables.init_array_va + (idx * ptr_sz) as u64;
                    let slot = &dyn_tables.init_array[idx * ptr_sz..(idx + 1) * ptr_sz];
                    let mut raw_ptr = if is_64 {
                        u64::from_le_bytes(slot.try_into().unwrap_or([0; 8]))
                    } else {
                        u32::from_le_bytes(slot.try_into().unwrap_or([0; 4])) as u64
                    };
                    if raw_ptr == 0 {
                        if let Some(&addend) = rela_addends.get(&slot_va) {
                            raw_ptr = addend;
                        }
                    }
                    if raw_ptr != 0 && raw_ptr != u64::MAX {
                        let is_thumb = !is_64 && (raw_ptr & 1) != 0;
                        let clean_ptr = if is_64 { raw_ptr } else { raw_ptr & !1 };
                        syms_map.entry(clean_ptr).or_insert(SymsDTO {
                            sym: format!("init_array_{}", idx),
                            value: clean_ptr,
                            size: 0,
                            thumb: is_thumb,
                            demangled: None,
                            jni_class: None,
                            jni_method: None,
                            json: None,
                        });
                    }
                }
            }
        }

        let image_id = content_id(&raw);
        let mut ctx = Self {
            path: path.to_string(),
            raw,
            syms_map,
            info_cache: std::sync::RwLock::new(None),
            symbol_index: std::sync::RwLock::new(None),
            unwind_table: std::sync::OnceLock::new(),
            undo_stack: Vec::new(),
            renames: 0,
            got_imports,
            revision: next_revision(),
            symbol_epoch: AtomicU64::new(0),
            image_id,
            variables: Default::default(),
            cff_notes: std::sync::RwLock::new(HashMap::new()),
            cff_image: std::sync::RwLock::new(None),
        };
        ctx.scan_dynamic_jni();
        Ok(ctx)
    }

    /// `RegisterNatives` entries found in `JNI_OnLoad`, as
    /// `(address, method name, signature)`. The table carries no class name, so
    /// this is a native-side registration, not proof of which Java class owns it.
    pub fn register_natives(&self) -> Vec<(u64, String, String)> {
        match self.get_info() {
            Ok(info) => register_native_rows(&info.syms),
            Err(_) => Vec::new(),
        }
    }

    pub fn get_info(&self) -> Result<ElfInfo, String> {
        // Fast path: return the memoized result instead of re-parsing the ELF.
        if let Ok(guard) = self.info_cache.read() {
            if let Some(cached) = guard.as_ref() {
                return Ok(cached.clone());
            }
        }
        let obj_file =
            object::File::parse(&*self.raw).map_err(|e| format!("Failed to parse ELF: {}", e))?;

        let is_64 = obj_file.is_64();
        let entry = obj_file.entry();

        let e_machine = match obj_file.architecture() {
            object::Architecture::Aarch64 => 183, // EM_AARCH64
            object::Architecture::Arm => 40,      // EM_ARM
            object::Architecture::X86_64 => 62,   // EM_X86_64
            object::Architecture::I386 => 3,      // EM_386
            object::Architecture::Riscv64 => 243, // EM_RISCV
            _ => 0,
        };

        let mut soname = String::new();
        let mut libraries = Vec::new();
        let interpreter = None;

        // Extract soname and DT_NEEDED from dynamic section
        let mut dynstr_data = Vec::new();
        let mut dynamic_data = Vec::new();

        for section in obj_file.sections() {
            if let Ok(name) = section.name() {
                if name == ".dynstr" {
                    if let Ok(data) = section.data() {
                        dynstr_data = data.to_vec();
                    }
                } else if name == ".dynamic" {
                    if let Ok(data) = section.data() {
                        dynamic_data = data.to_vec();
                    }
                }
            }
        }

        if dynstr_data.len() <= 1 || dynamic_data.len() <= 1 {
            let dyn_tables = extract_dynamic_tables(&self.raw, is_64);
            if dynstr_data.len() <= 1 && !dyn_tables.dynstr.is_empty() {
                dynstr_data = dyn_tables.dynstr.to_vec();
            }
            if dynamic_data.len() <= 1 && !dyn_tables.dynamic.is_empty() {
                dynamic_data = dyn_tables.dynamic.to_vec();
            }
        }

        if !dynstr_data.is_empty() && !dynamic_data.is_empty() {
            let read_dyn_str = |off: usize| -> Option<String> {
                if off < dynstr_data.len() {
                    let slice = &dynstr_data[off..];
                    if let Some(nul) = slice.iter().position(|&b| b == 0) {
                        return Some(String::from_utf8_lossy(&slice[..nul]).to_string());
                    }
                }
                None
            };

            if is_64 {
                for chunk in dynamic_data.as_chunks::<16>().0 {
                    let tag = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let val = u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize;
                    if tag == 1 {
                        // DT_NEEDED
                        if let Some(lib_name) = read_dyn_str(val) {
                            libraries.push(lib_name);
                        }
                    } else if tag == 14 {
                        // DT_SONAME
                        if let Some(s) = read_dyn_str(val) {
                            soname = s;
                        }
                    }
                }
            } else {
                for chunk in dynamic_data.as_chunks::<8>().0 {
                    let tag = u32::from_le_bytes(chunk[0..4].try_into().unwrap()) as u64;
                    let val = u32::from_le_bytes(chunk[4..8].try_into().unwrap()) as usize;
                    if tag == 1 {
                        // DT_NEEDED
                        if let Some(lib_name) = read_dyn_str(val) {
                            libraries.push(lib_name);
                        }
                    } else if tag == 14 {
                        // DT_SONAME
                        if let Some(s) = read_dyn_str(val) {
                            soname = s;
                        }
                    }
                }
            }
        }

        let mut syms: Vec<SymsDTO> = self.syms_map.values().cloned().collect();
        syms.sort_by_key(|s| s.value);

        let segments = extract_elf_segments(&self.raw, is_64);
        let mut sections = Vec::new();
        for sec in obj_file.sections() {
            let name = sec.name().unwrap_or("").to_string();
            let (offset, _) = sec.file_range().unwrap_or((0, 0));
            let flags = if let object::SectionFlags::Elf { sh_flags, .. } = sec.flags() {
                let sh_flags = sh_flags.0;
                format!(
                    "{}{}{}",
                    if (sh_flags & 0x2) != 0 { "A" } else { "-" },
                    if (sh_flags & 0x1) != 0 { "W" } else { "-" },
                    if (sh_flags & 0x4) != 0 { "X" } else { "-" }
                )
            } else {
                "---".to_string()
            };
            let sh_type = format!("{:?}", sec.kind());
            sections.push(ElfSectionDTO {
                name,
                sh_type,
                flags,
                vaddr: sec.address(),
                offset,
                size: sec.size(),
            });
        }

        let info = ElfInfo {
            e_machine,
            entry,
            is_64,
            soname,
            interpreter,
            libraries,
            syms,
            segments,
            sections,
        };
        // Cache the successful build. If another thread raced us, keep whichever
        // value landed first; both are identical in content.
        if let Ok(mut guard) = self.info_cache.write() {
            if guard.is_none() {
                *guard = Some(info.clone());
            }
        }
        Ok(info)
    }

    /// The `.eh_frame` entries by start address, read once per file.
    pub(crate) fn unwind_table(&self) -> &[crate::discovery::UnwindRow] {
        self.unwind_table
            .get_or_init(|| std::sync::Arc::new(crate::discovery::read_unwind_table(&self.raw)))
    }

    /// Return the name of the symbol whose address range encloses `vaddr`.
    /// Uses an exact-match fast path, then a binary search over a lazily-built
    /// sorted (start, end, name) table. This replaces the previous O(n) linear
    /// scan that `plugins::find_enclosing_symbol` did for every finding.
    pub fn enclosing_symbol(&self, vaddr: u64) -> Option<String> {
        if let Some(sym) = self.syms_map.get(&vaddr) {
            return Some(sym.demangled.clone().unwrap_or_else(|| sym.sym.clone()));
        }
        // Lazily build the sorted symbol index under a write lock, then read it
        // back under a read lock for the binary search. The index is invalidated
        // (reset to None) whenever syms_map mutates, so it is rebuilt on demand.
        if let Ok(mut guard) = self.symbol_index.write() {
            if guard.is_none() {
                let mut v: Vec<(u64, u64, String)> = self
                    .syms_map
                    .iter()
                    .filter(|(addr, _)| **addr != 0)
                    .map(|(&addr, sym)| {
                        let end = if sym.size > 0 {
                            addr.saturating_add(sym.size)
                        } else {
                            addr.saturating_add(0x1000)
                        };
                        (
                            addr,
                            end,
                            sym.demangled.clone().unwrap_or_else(|| sym.sym.clone()),
                        )
                    })
                    .collect();
                v.sort_by_key(|e| e.0);
                *guard = Some(v);
            }
        }
        let index_guard = match self.symbol_index.read() {
            Ok(g) => g,
            Err(_) => return None,
        };
        let index = index_guard.as_ref()?;
        // Find the greatest start <= vaddr, then verify vaddr < its end.
        match index.binary_search_by(|e| {
            if e.0 <= vaddr {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            }
        }) {
            Ok(_) => None, // exact start handled above; should not reach here
            Err(0) => None,
            Err(pos) => {
                let (_, end, name) = &index[pos - 1];
                if vaddr < *end {
                    Some(name.clone())
                } else {
                    None
                }
            }
        }
    }

    /// Return the smallest symbol start address strictly greater than `vaddr`.
    /// Used to bound a function's extent so a size-0 / unknown symbol cannot
    /// decode into the following function before hitting a terminator.
    /// Reuses the same lazily-built sorted symbol index as `enclosing_symbol`.
    pub fn next_symbol_start(&self, vaddr: u64) -> Option<u64> {
        if let Ok(mut guard) = self.symbol_index.write() {
            if guard.is_none() {
                let mut v: Vec<(u64, u64, String)> = self
                    .syms_map
                    .iter()
                    .filter(|(addr, _)| **addr != 0)
                    .map(|(&addr, sym)| {
                        let end = if sym.size > 0 {
                            addr.saturating_add(sym.size)
                        } else {
                            addr.saturating_add(0x1000)
                        };
                        (
                            addr,
                            end,
                            sym.demangled.clone().unwrap_or_else(|| sym.sym.clone()),
                        )
                    })
                    .collect();
                v.sort_by_key(|e| e.0);
                *guard = Some(v);
            }
        }
        let index_guard = self.symbol_index.read().ok()?;
        let index = index_guard.as_ref()?;
        // First entry whose start is strictly greater than vaddr.
        let pos = index.partition_point(|e| e.0 <= vaddr);
        index.get(pos).map(|e| e.0)
    }

    /// Invalidate the memoized `get_info()` result and the sorted symbol index.
    /// MUST be called after any mutation of `syms_map` (rename_function, Il2Cpp
    /// symbol injection) so the next `get_info()` / `enclosing_symbol()` rebuild
    /// from the current symbol table instead of returning stale data.
    pub fn invalidate_symbol_caches(&self) {
        // A fresh process-unique edition: annotations and the Ghidra image
        // keyed on it must not serve a listing made before the change.
        self.symbol_epoch
            .store(next_symbol_epoch(), Ordering::Relaxed);
        if let Ok(mut g) = self.info_cache.write() {
            *g = None;
        }
        if let Ok(mut g) = self.symbol_index.write() {
            *g = None;
        }
    }

    /// This context's symbol-table edition. Changes on every rename, discovery
    /// pass or Il2Cpp symbol injection.
    pub fn symbol_epoch(&self) -> u64 {
        self.symbol_epoch.load(Ordering::Relaxed)
    }

    pub fn executable_regions(&self) -> Vec<(u64, u64, u64)> {
        let mut regions: Vec<(u64, u64, u64)> = Vec::new();
        if let Ok(obj) = object::File::parse(&*self.raw) {
            let mut ranges: Vec<(u64, u64, u64)> = obj
                .sections()
                .filter(|sec| {
                    matches!(
                        sec.flags(),
                        object::SectionFlags::Elf { sh_flags, .. } if sh_flags.0 & 0x4 != 0
                    )
                })
                .filter_map(|sec| {
                    let (file_off, file_size) = sec.file_range()?;
                    Some((sec.address(), file_off, sec.size().min(file_size)))
                })
                .collect();
            if ranges.is_empty() {
                ranges = obj
                    .segments()
                    .filter(|seg| {
                        matches!(
                            seg.flags(),
                            object::SegmentFlags::Elf { p_flags, .. } if p_flags.0 & 1 != 0
                        )
                    })
                    .map(|seg| {
                        let (file_off, file_size) = seg.file_range();
                        (seg.address(), file_off, seg.size().min(file_size))
                    })
                    .collect();
            }
            regions = ranges;
        }
        regions.sort_by_key(|r| r.0);
        regions.dedup_by_key(|r| r.0);
        regions
    }

    /// Where the code of this session's image begins: the file's own function
    /// symbols, its import stubs, and the functions discovery or a rename added,
    /// all within the executable regions and without the Thumb bit.
    pub fn code_functions(&self) -> BTreeSet<u64> {
        let regions = self.executable_regions();
        let in_code = |address: u64| {
            regions
                .iter()
                .any(|(start, _, len)| address >= *start && address - start < *len)
        };
        let data_symbols: std::collections::HashSet<u64> = object::File::parse(&*self.raw)
            .map(|obj| {
                obj.symbols()
                    .chain(obj.dynamic_symbols())
                    .filter(|sym| sym.kind() == object::SymbolKind::Data)
                    .map(|sym| sym.address())
                    .collect()
            })
            .unwrap_or_default();
        let mut starts: BTreeSet<u64> = self.function_addresses().into_iter().collect();
        starts.extend(self.plt_stubs().map(|(stub, _)| stub));
        starts.extend(
            self.syms_map
                .keys()
                .map(|&address| self.code_address(address))
                .filter(|address| !data_symbols.contains(address)),
        );
        starts.extend(
            self.unwind_table()
                .iter()
                .map(|row| self.code_address(row.start)),
        );
        starts.retain(|&address| address != 0 && in_code(address));
        starts
    }

    /// Whether the function at `address` is Thumb code, going by its symbol.
    pub fn is_thumb_function(&self, address: u64) -> bool {
        // e_machine from the header: `get_info` copies every symbol.
        self.raw.get(18..20) == Some(&[40, 0][..])
            && self
                .syms_map
                .get(&address)
                .is_some_and(|sym| sym.thumb || sym.value & 1 != 0)
    }

    /// The name of the function or import stub that starts at `address`.
    /// `stubs` is `plt_stubs()` collected, so a pass over the code reads it once.
    pub fn code_name(&self, stubs: &HashMap<u64, &str>, address: u64) -> Option<String> {
        if let Some(sym) = self.syms_map.get(&address) {
            return Some(sym.demangled.clone().unwrap_or_else(|| sym.sym.clone()));
        }
        stubs.get(&address).map(|name| format!("{name}@plt"))
    }

    /// One page of the whole-image listing, in address order: instructions of
    /// the executable regions, with the strings and pointer slots between them.
    /// It starts at `from` (the first code or data when `None`) and holds at
    /// most `max_rows` rows; `next` is where the following page starts.
    ///
    /// Code is decoded in pieces that begin at function starts, so a symbol's
    /// Thumb state applies and padding in one function cannot put the next one
    /// out of step. Cancelable: a stopped pass is an error, never a short page.
    pub fn full_listing(&self, from: Option<u64>, max_rows: usize) -> Result<FullListing, String> {
        let from = from.unwrap_or(0);
        let max_rows = max_rows.max(1);
        let obj =
            object::File::parse(&*self.raw).map_err(|e| format!("Failed to parse ELF: {e}"))?;
        let starts = self.code_functions();
        let stubs: HashMap<u64, &str> = self.plt_stubs().collect();

        let data = self.listing_data(&obj)?;
        let mut data_at = data.partition_point(|line| line.address < from);
        let mut page = FullListing {
            functions: starts.len(),
            ..Default::default()
        };
        let mut rows = 0usize;
        // Data rows below `limit`; false when the page filled up first.
        let push_data =
            |page: &mut FullListing, rows: &mut usize, data_at: &mut usize, limit: u64| {
                while let Some(line) = data.get(*data_at).filter(|line| line.address < limit) {
                    if *rows >= max_rows {
                        page.next = Some(line.address);
                        return false;
                    }
                    page.data.push(line.clone());
                    *rows += 1;
                    *data_at += 1;
                }
                true
            };

        self.decode_code(from, &starts, &mut |ins, thumb| {
            if !push_data(&mut page, &mut rows, &mut data_at, ins.address) {
                return false;
            }
            if rows >= max_rows {
                page.next = Some(ins.address);
                return false;
            }
            if starts.contains(&ins.address) {
                page.headers.push(crate::model::ListingHeader {
                    address: ins.address,
                    name: self
                        .code_name(&stubs, ins.address)
                        .unwrap_or_else(|| format!("sub_{:08X}", ins.address)),
                    thumb,
                });
            }
            page.instructions.push(ins);
            rows += 1;
            true
        })?;
        if page.next.is_none() {
            push_data(&mut page, &mut rows, &mut data_at, u64::MAX);
        }
        page.truncated = page.next.is_some();
        Ok(page)
    }

    /// Decode the code from `from` on, in address order: every executable
    /// region, cut at each function start in `starts` (and at least every
    /// 64 KiB), so a caller that stops early decodes little more than it saw.
    /// `visit` gets each instruction and whether it is Thumb, and returns false
    /// to stop. Cancelable.
    pub(crate) fn decode_code(
        &self,
        from: u64,
        starts: &BTreeSet<u64>,
        visit: &mut dyn FnMut(CodeInsItem, bool) -> bool,
    ) -> Result<(), String> {
        const PIECE: u64 = 0x1_0000;
        let obj =
            object::File::parse(&*self.raw).map_err(|e| format!("Failed to parse ELF: {e}"))?;
        let arch = crate::elf_parser::machine_of(&obj);
        let sections: Vec<(u64, u64, String)> = obj
            .sections()
            .filter(|sec| sec.size() > 0 && sec.address() > 0)
            .filter_map(|sec| Some((sec.address(), sec.size(), sec.name().ok()?.to_string())))
            .collect();
        let stubs: HashMap<u64, &str> = self.plt_stubs().collect();

        let mut pieces: Vec<(u64, u64, u64, bool)> = Vec::new(); // (start, end, file offset, thumb)
        for (region, offset, len) in self.executable_regions() {
            let region_end = region.saturating_add(len);
            let inside: Vec<u64> = starts.range(region..region_end).copied().collect();
            // Before the first function the state is that function's.
            let mut thumb = inside.first().is_some_and(|&a| self.is_thumb_function(a));
            let mut at = region;
            let mut next_function = 0;
            while at < region_end {
                while next_function < inside.len() && inside[next_function] <= at {
                    thumb = self.is_thumb_function(inside[next_function]);
                    next_function += 1;
                }
                let stop = inside
                    .get(next_function)
                    .copied()
                    .unwrap_or(region_end)
                    .min(at.saturating_add(PIECE));
                pieces.push((at, stop, offset + (at - region), thumb));
                at = stop;
            }
        }
        pieces.sort_by_key(|piece| piece.0);

        let mut engines: HashMap<bool, capstone::Capstone> = HashMap::new();
        for &(start, end, offset, thumb) in pieces.iter().filter(|p| p.1 > from) {
            crate::request::check()?;
            let file_start = (offset as usize).min(self.raw.len());
            let file_end = file_start
                .saturating_add((end - start) as usize)
                .min(self.raw.len());
            let engine = match engines.entry(thumb) {
                std::collections::hash_map::Entry::Occupied(found) => found.into_mut(),
                std::collections::hash_map::Entry::Vacant(free) => {
                    free.insert(crate::disasm::build_capstone(arch, thumb, true)?)
                }
            };
            let is_jni = self.syms_map.get(&start).is_some_and(|s| {
                s.sym.starts_with("Java_") || s.sym == "JNI_OnLoad" || s.jni_method.is_some()
            });
            // Only exact names: a branch into the middle of a function is not
            // a call to it.
            let resolver = |address: u64| {
                self.code_name(&stubs, address).or_else(|| {
                    self.get_string_at_vaddr(address)
                        .map(|text| crate::decompiler::c_string_literal(&text))
                })
            };
            let code = crate::disasm::disassemble_with_cs(
                engine,
                arch,
                &self.raw[file_start..file_end],
                start,
                end - start,
                Some(&resolver),
                is_jni,
            )?;
            for mut ins in code.data.into_iter().filter(|ins| ins.address >= from) {
                ins.section = sections
                    .iter()
                    .find(|(base, size, _)| ins.address >= *base && ins.address - base < *size)
                    .map(|(_, _, name)| name.clone());
                if !visit(ins, thumb) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// The listing's data rows by address: the strings, and the pointer slots
    /// of the relocation tables with what they point at.
    fn listing_data(
        &self,
        obj: &object::File<'_>,
    ) -> Result<Vec<crate::model::ListingData>, String> {
        let strings: HashMap<u64, String> = self
            .extract_strings()?
            .data
            .iter()
            .filter(|item| item.vaddr != 0)
            .map(|item| {
                let text = crate::decompiler::c_string_literal(&item.string);
                (item.vaddr, text)
            })
            .collect();
        let mut data: Vec<crate::model::ListingData> = strings
            .iter()
            .map(|(&address, text)| crate::model::ListingData {
                address,
                kind: "string".to_string(),
                value: text.clone(),
            })
            .collect();
        // A RELA library keeps a pointer's value in its relocation.
        let addends: HashMap<u64, u64> = crate::relocs::read(obj)
            .entries
            .into_iter()
            .filter_map(|reloc| Some((reloc.at, reloc.addend.filter(|addend| *addend > 0)? as u64)))
            .collect();
        let width = if obj.is_64() { 8 } else { 4 };
        for section in obj.sections() {
            if !matches!(
                section.name().unwrap_or(""),
                ".data.rel.ro" | ".got" | ".got.plt" | ".init_array" | ".fini_array"
            ) {
                continue;
            }
            let Ok(bytes) = section.data() else {
                continue;
            };
            for (index, slot) in bytes.chunks_exact(width).enumerate() {
                let address = section.address() + (index * width) as u64;
                if let Some((import, _)) = self.got_import(address) {
                    data.push(crate::model::ListingData {
                        address,
                        kind: "pointer".to_string(),
                        value: format!("{import} (import)"),
                    });
                    continue;
                }
                let value = addends.get(&address).copied().unwrap_or_else(|| {
                    let mut word = [0u8; 8];
                    word[..width].copy_from_slice(slot);
                    u64::from_le_bytes(word)
                });
                if value == 0 || self.vaddr_to_offset(value).is_none() {
                    continue;
                }
                let target = strings
                    .get(&value)
                    .cloned()
                    .or_else(|| self.enclosing_symbol(self.code_address(value)))
                    .map(|name| format!(" -> {name}"))
                    .unwrap_or_default();
                data.push(crate::model::ListingData {
                    address,
                    kind: "pointer".to_string(),
                    value: format!("0x{value:x}{target}"),
                });
            }
        }
        // A pointer slot wins over a string found in the same bytes.
        data.sort_by(|a, b| a.address.cmp(&b.address).then(a.kind.cmp(&b.kind)));
        data.dedup_by_key(|line| line.address);
        Ok(data)
    }

    pub fn vaddr_to_offset(&self, vaddr: u64) -> Option<u64> {
        if vaddr == 0 {
            return None;
        }
        let obj_file = object::File::parse(&*self.raw).ok()?;

        // Try the section headers first.
        for section in obj_file.sections() {
            let sec_addr = section.address();
            let sec_size = section.size();
            // In ELF, sections not loaded into memory have VMA 0; only allocated sections have valid VMA
            if sec_addr == 0 || sec_size == 0 {
                continue;
            }
            if let Some(sec_end) = sec_addr.checked_add(sec_size) {
                if vaddr >= sec_addr && vaddr < sec_end {
                    let delta = vaddr - sec_addr;
                    // `size()` can exceed the bytes actually present in the file
                    // (SHT_NOBITS/compressed or a crafted header), so the file
                    // range, not the section range, bounds the result.
                    if let Some((file_off, file_size)) = section.file_range() {
                        if delta < file_size {
                            if let Some(offset) = file_off.checked_add(delta) {
                                // A header can claim bytes past the file; only
                                // offsets that actually exist are usable.
                                if offset < self.raw.len() as u64 {
                                    return Some(offset);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Program headers (PT_LOAD segments), a fallback for stripped / packed binaries.
        for segment in obj_file.segments() {
            let seg_addr = segment.address();
            let seg_size = segment.size();
            if seg_size == 0 {
                continue;
            }
            if let Some(seg_end) = seg_addr.checked_add(seg_size) {
                if vaddr >= seg_addr && vaddr < seg_end {
                    let (file_off, file_size) = segment.file_range();
                    let delta = vaddr - seg_addr;
                    if delta < file_size {
                        if let Some(offset) = file_off.checked_add(delta) {
                            if offset < self.raw.len() as u64 {
                                return Some(offset);
                            }
                        }
                    }
                }
            }
        }

        None
    }

    pub fn offset_to_vaddr(&self, offset: u64) -> Option<u64> {
        let obj_file = object::File::parse(&*self.raw).ok()?;

        for section in obj_file.sections() {
            if let Some((file_off, file_size)) = section.file_range() {
                let Some(end) = file_off.checked_add(file_size) else {
                    continue;
                };
                let end = end.min(self.raw.len() as u64);
                if offset >= file_off && offset < end {
                    if let Some(vaddr) = section.address().checked_add(offset - file_off) {
                        return Some(vaddr);
                    }
                }
            }
        }

        for segment in obj_file.segments() {
            let (file_off, file_size) = segment.file_range();
            let Some(end) = file_off.checked_add(file_size) else {
                continue;
            };
            let end = end.min(self.raw.len() as u64);
            if offset >= file_off && offset < end {
                if let Some(vaddr) = segment.address().checked_add(offset - file_off) {
                    return Some(vaddr);
                }
            }
        }

        None
    }

    pub fn get_string_at_vaddr(&self, vaddr: u64) -> Option<String> {
        let offset = self.vaddr_to_offset(vaddr)? as usize;
        if offset >= self.raw.len() {
            return None;
        }
        let slice = &self.raw[offset..];
        let end = slice.iter().position(|&b| b == 0)?;
        if (2..=80).contains(&end) {
            if let Ok(s) = std::str::from_utf8(&slice[..end]) {
                if s.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                    return Some(s.to_string());
                }
            }
        }
        None
    }

    pub fn is_executable_address(&self, address: u64) -> bool {
        // Correctness: an address only counts as executable if it provably falls
        // inside an executable section OR an executable PT_LOAD segment. The
        // previous fallback returned `true` for ANY address that matched no
        // region (and for any unparseable file), which let `validate_patch_target`
        // accept writes into .rodata/.data or into a completely bogus vaddr.
        //
        // Section-stripped/packed ELFs (e.g. LIAPP) are still handled: their
        // PT_LOAD segments carry the real PF_X flag, and the segment loop below
        // is authoritative when no section claims the address.
        let obj = match object::File::parse(&*self.raw) {
            Ok(o) => o,
            // Cannot prove executability without a parseable object; refuse.
            Err(_) => return false,
        };
        use object::{Object, ObjectSection};
        for section in obj.sections() {
            let start = section.address();
            let size = section.size();
            if size > 0 && address >= start && address < start.saturating_add(size) {
                // The section's own SHF_EXECINSTR flag decides. A name test
                // ("text", "plt", "init", "fini") used to run first and
                // matched .got.plt, .rela.plt, .init_array and .fini_array, so
                // patches were written into relocation and constructor tables.
                if let object::SectionFlags::Elf { sh_flags, .. } = section.flags() {
                    let shf_execinstr = 0x4u64;
                    if (sh_flags.0 & shf_execinstr) != 0 {
                        return true;
                    }
                }
                // Address is inside a *known* non-executable section: definitively false.
                return false;
            }
        }
        use object::ObjectSegment;
        for segment in obj.segments() {
            let start = segment.address();
            let size = segment.size();
            if size > 0 && address >= start && address < start.saturating_add(size) {
                if let object::SegmentFlags::Elf { p_flags, .. } = segment.flags() {
                    return (p_flags.0 & 1) != 0; // PF_X = 1
                }
                // Segment found but flags are non-ELF: cannot prove executable.
                return false;
            }
        }
        // Not inside any section or segment: not executable.
        false
    }

    pub fn get_section_name_for_vaddr(&self, address: u64) -> Option<String> {
        if let Ok(obj) = object::File::parse(&*self.raw) {
            use object::{Object, ObjectSection};
            for section in obj.sections() {
                let start = section.address();
                let size = section.size();
                if address >= start && address - start < size {
                    return section.name().ok().map(|s| s.to_string());
                }
            }
        }
        None
    }

    /// Find `JNINativeMethod` tables (`{name, signature, function}` triples
    /// passed to `RegisterNatives`) and name the functions they point at.
    /// Returns how many functions were named.
    pub fn scan_dynamic_jni(&mut self) -> usize {
        let Ok(obj) = object::File::parse(&*self.raw) else {
            return 0;
        };
        let is_64 = obj.is_64();
        let arm32 = obj.architecture() == object::Architecture::Arm;
        let width = if is_64 { 8 } else { 4 };

        let mut code: Vec<(u64, u64)> = Vec::new();
        let mut data: Vec<(u64, Vec<u8>)> = Vec::new();
        for section in obj.sections() {
            let bytes = || section.data().ok().filter(|bytes| !bytes.is_empty());
            match section.name().unwrap_or("") {
                ".text" => code.push((
                    section.address(),
                    section.address().saturating_add(section.size()),
                )),
                ".data" | ".rodata" | ".data.rel.ro" => {
                    if let Some(bytes) = bytes() {
                        data.push((section.address(), bytes.to_vec()));
                    }
                }
                _ => {}
            }
        }
        if code.is_empty() {
            return 0;
        }

        relocate(&obj, &mut data);

        let word = |bytes: &[u8], at: usize| -> u64 {
            let mut value = [0u8; 8];
            value[..width].copy_from_slice(&bytes[at..at + width]);
            u64::from_le_bytes(value)
        };
        let mut discovered = Vec::new();
        for (start, bytes) in &data {
            // A table starts at any pointer-aligned address, not only at a
            // multiple of the entry size from the section start.
            let mut at = (start.wrapping_neg() % width as u64) as usize;
            while at + 3 * width <= bytes.len() {
                let function = word(bytes, at + 2 * width);
                let entry = if arm32 { function & !1 } else { function };
                let row = code
                    .iter()
                    .any(|(from, to)| entry >= *from && entry < *to)
                    .then(|| {
                        let signature = self.get_string_at_vaddr(word(bytes, at + width))?;
                        if !is_jni_signature(&signature) {
                            return None;
                        }
                        let name = self.get_string_at_vaddr(word(bytes, at))?;
                        let valid = !name.is_empty()
                            && name.len() <= 256
                            && name
                                .chars()
                                .all(|c| c.is_alphanumeric() || c == '_' || c == '$');
                        valid.then_some((entry, name, signature))
                    })
                    .flatten();
                match row {
                    Some((entry, name, signature)) => {
                        discovered.push((entry, arm32 && function & 1 != 0, name, signature));
                        at += 3 * width;
                    }
                    None => at += width,
                }
            }
        }

        let count = discovered.len();
        for (address, thumb, name, signature) in discovered {
            use std::collections::btree_map::Entry;
            match self.syms_map.entry(address) {
                // A name from the symbol table says more than the method name.
                Entry::Occupied(mut entry) => {
                    let symbol = entry.get_mut();
                    if registered_native(symbol).is_none() {
                        symbol.jni_method = Some(name);
                        symbol.json = Some(signature);
                    }
                }
                Entry::Vacant(entry) => {
                    let display = format!("{name}{DYNAMIC_JNI}");
                    entry.insert(SymsDTO {
                        sym: display.clone(),
                        value: address,
                        size: 0,
                        thumb,
                        demangled: Some(display),
                        jni_class: None,
                        jni_method: Some(name),
                        json: Some(signature),
                    });
                }
            }
        }
        count
    }

    /// Addresses of symbols that are code: `STT_FUNC` (or a symbol with no
    /// explicit type) in `.dynsym` or `.symtab`. `syms_map` also carries data
    /// symbols such as vtables and jump tables, and a coverage pass that
    /// emulates every entry must not count those as failed functions.
    pub fn function_addresses(&self) -> std::collections::HashSet<u64> {
        let mut out = std::collections::HashSet::new();
        let Ok(obj) = object::File::parse(&self.raw[..]) else {
            return out;
        };
        for sym in obj.dynamic_symbols().chain(obj.symbols()) {
            if sym.address() == 0 || sym.is_undefined() {
                continue;
            }
            match sym.kind() {
                object::SymbolKind::Text => {
                    out.insert(self.code_address(sym.address()));
                }
                object::SymbolKind::Unknown => {
                    // Compilers that emit no type at all (stripped `.symtab`
                    // or old linkers) still mark real entries through
                    // `syms_map`; mapping symbols like `$d`/`$x` do not.
                    // The linker's own names (`_DYNAMIC`) have no type either and
                    // are data.
                    let name = sym.name().unwrap_or("");
                    if self.is_executable_address(sym.address())
                        && self
                            .syms_map
                            .get(&(self.code_address(sym.address())))
                            .map(|s| s.sym == name)
                            .unwrap_or(false)
                    {
                        out.insert(self.code_address(sym.address()));
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Name the function at `address`; returns the address the name is stored
    /// under (without the Thumb bit on 32-bit ARM, as given elsewhere).
    pub fn rename_function(&mut self, address: u64, new_name: &str) -> u64 {
        let clean_addr = self.code_address(address);
        // A C++ symbol is shown as one of this file is.
        let shown = demangle_name(new_name).unwrap_or_else(|| new_name.to_string());
        if let Some(sym) = self.syms_map.get_mut(&clean_addr) {
            sym.sym = new_name.to_string();
            sym.demangled = Some(shown);
        } else {
            self.syms_map.insert(
                clean_addr,
                SymsDTO {
                    sym: new_name.to_string(),
                    value: clean_addr,
                    size: 0,
                    thumb: false,
                    demangled: Some(shown),
                    jni_class: None,
                    jni_method: Some(new_name.to_string()),
                    json: None,
                },
            );
        }
        self.renames += 1;
        // The memoized ElfInfo (get_info) and the enclosing-symbol index both
        // derive from syms_map; drop them so the next query reflects the rename.
        self.invalidate_symbol_caches();
        clean_addr
    }

    /// The address code at `address` starts at: bit 0 selects Thumb on 32-bit
    /// ARM and is part of the address on every other architecture.
    pub fn code_address(&self, address: u64) -> u64 {
        let arm = self.raw.get(18..20) == Some([40u8, 0].as_slice());
        if arm {
            address & !1
        } else {
            address
        }
    }

    /// Name (and, with `ty`, type) the variable the decompiler calls
    /// `original` in the function containing `address`. An empty `name` with
    /// no type forgets the variable. Returns the function's start.
    pub fn set_variable(
        &mut self,
        address: u64,
        original: &str,
        name: &str,
        ty: Option<&str>,
    ) -> Result<u64, String> {
        let start = self.code_address(crate::decompiler::find_function_range(self, address).start);
        crate::decompiler::variables::set(&mut self.variables, start, original, name, ty)?;
        self.renames += 1;
        Ok(start)
    }

    /// Names added to the session by other means than [`Self::rename_function`]
    /// (an imported script): they exist only in memory too.
    pub(crate) fn names_added(&mut self) {
        self.renames += 1;
        self.invalidate_symbol_caches();
    }

    /// True when the session holds work that exists only in memory: a patch
    /// on the undo stack or a rename.
    pub fn has_unsaved_edits(&self) -> bool {
        !self.undo_stack.is_empty() || self.renames > 0
    }

    pub fn extract_strings(&self) -> Result<SData, String> {
        let obj_file =
            object::File::parse(&*self.raw).map_err(|e| format!("Failed to parse ELF: {}", e))?;

        let mut items = Vec::new();

        for section in obj_file.sections() {
            let name = section.name().unwrap_or("");
            // Scan data / string sections
            if name == ".rodata" || name == ".data" || name == ".data.rel.ro" || name == ".dynstr" {
                if let Ok(data) = section.data() {
                    let sec_vaddr = section.address();
                    let (sec_paddr, _) = section.file_range().unwrap_or((0, 0));

                    let mut i = 0;
                    while i < data.len() {
                        if data[i].is_ascii_graphic() {
                            let start = i;
                            while i < data.len() && data[i] >= 0x20 && data[i] <= 0x7e {
                                i += 1;
                            }
                            let len = i - start;
                            if len >= 4 {
                                // Minimum string length threshold
                                if let Ok(s) = std::str::from_utf8(&data[start..i]) {
                                    items.push(SDataItem {
                                        paddr: sec_paddr + start as u64,
                                        vaddr: sec_vaddr + start as u64,
                                        size: len,
                                        string: s.to_string(),
                                    });
                                }
                            }
                        }
                        i += 1;
                    }
                }
            }
        }

        // Fallback for section-stripped / section-corrupted ELFs (e.g. LIAPP):
        // scan PT_LOAD segments for NUL-terminated or >= 5-char printable ASCII strings.
        if items.is_empty() {
            for segment in obj_file.segments() {
                if let Ok(data) = segment.data() {
                    let seg_vaddr = segment.address();
                    let (seg_paddr, _) = segment.file_range();
                    let is_exec = matches!(
                        segment.flags(),
                        object::SegmentFlags::Elf { p_flags, .. } if (p_flags.0 & 1) != 0
                    );
                    let mut i = 0usize;
                    while i < data.len() {
                        if data[i].is_ascii_graphic() {
                            let start = i;
                            while i < data.len() && data[i] >= 0x20 && data[i] <= 0x7e {
                                i += 1;
                            }
                            let len = i - start;
                            let nul_term = data.get(i) == Some(&0);
                            let min_len = if is_exec && !nul_term { 6 } else { 4 };
                            if len >= min_len && (!is_exec || nul_term || len >= 6) {
                                if let Ok(s) = std::str::from_utf8(&data[start..i]) {
                                    items.push(SDataItem {
                                        paddr: seg_paddr + start as u64,
                                        vaddr: seg_vaddr + start as u64,
                                        size: len,
                                        string: s.to_string(),
                                    });
                                }
                            }
                        }
                        i += 1;
                    }
                }
            }
        }

        Ok(SData { data: items })
    }

    /// Snapshot of the undo log, oldest first. Used by `list_patches` to
    /// report what the next `save` would write, with each row's own before
    /// and after bytes so two patches of one address keep separate timelines.
    pub fn undo_entries(&self) -> Vec<UndoEntry> {
        self.undo_stack.clone()
    }

    /// Imported symbol behind a GOT slot (a relocation `r_offset`), with the PLT
    /// stub that jumps through it when the stub was decoded.
    pub fn got_import(&self, slot: u64) -> Option<(&str, Option<u64>)> {
        self.got_imports
            .get(&slot)
            .map(|(name, stub)| (name.as_str(), *stub))
    }

    /// Every decoded PLT stub with the symbol it jumps to, for a pass that
    /// would otherwise ask [`Self::stub_import`] for each call it meets.
    pub(crate) fn stub_names(&self) -> HashMap<u64, &str> {
        self.got_imports
            .values()
            .filter_map(|(name, stub)| Some(((*stub)?, name.as_str())))
            .collect()
    }

    /// Imported symbol whose PLT stub is `stub`, when the stub was decoded.
    pub fn stub_import(&self, stub: u64) -> Option<&str> {
        self.got_imports
            .values()
            .find(|(_, slot_stub)| *slot_stub == Some(stub))
            .map(|(name, _)| name.as_str())
    }

    /// The function or data called `name`. A library that calls its own exported
    /// function has the name twice, once on an import stub: the stub is only the
    /// answer when there is nothing else.
    pub fn find_symbol(&self, name: &str) -> Option<&SymsDTO> {
        let stubs: std::collections::HashSet<u64> = self
            .plt_stubs()
            .filter(|(_, import)| *import == name)
            .map(|(address, _)| address)
            .collect();
        self.syms_map
            .values()
            .filter(|sym| sym.sym == name)
            .min_by_key(|sym| stubs.contains(&sym.value))
    }

    /// `(PLT stub address, import name)` for every stub the relocation scan
    /// decoded. The Ghidra bridge names these so `bl <plt>` is a call to an
    /// import instead of a jump into unnamed data.
    pub fn plt_stubs(&self) -> impl Iterator<Item = (u64, &str)> {
        self.got_imports
            .values()
            .filter_map(|(name, stub)| stub.map(|addr| (addr, name.as_str())))
    }

    pub fn read_string_at(&self, address: u64, max_len: u64) -> String {
        if let Some(off) = self.vaddr_to_offset(address) {
            let off = off as usize;
            if off < self.raw.len() {
                let limit = std::cmp::min(self.raw.len(), off + max_len as usize);
                let slice = &self.raw[off..limit];
                if let Some(nul) = slice.iter().position(|&b| b == 0) {
                    return String::from_utf8_lossy(&slice[..nul]).to_string();
                } else {
                    return String::from_utf8_lossy(slice).to_string();
                }
            }
        }
        String::new()
    }

    pub fn patch_bytes(&mut self, address: u64, patch: &[u8]) -> Result<(), String> {
        let offset = self.vaddr_to_offset(address).ok_or_else(|| {
            format!(
                "Could not map virtual address 0x{:x} to file offset",
                address
            )
        })?;
        let offset =
            usize::try_from(offset).map_err(|_| "Patch offset is too large".to_string())?;
        let end = offset
            .checked_add(patch.len())
            .filter(|end| *end <= self.raw.len())
            .ok_or_else(|| "Patch exceeds file boundary".to_string())?;

        // Record undo before mutating, so this path is reversible too.
        // A write of identical bytes is a no-op: nothing to undo, no row.
        let original = self.raw[offset..end].to_vec();
        if original != patch {
            self.undo_stack.push(UndoEntry {
                address,
                original,
                patched: patch.to_vec(),
            });
            self.revision = next_revision();
        }
        self.raw[offset..end].copy_from_slice(patch);
        Ok(())
    }

    /// Record an undo entry for an in-place write that bypasses `patch_bytes`
    /// (quick/assemble/plugin/propagation write `raw` directly after their own
    /// validation). Call this immediately before such a write. Identical bytes
    /// are a no-op and record nothing.
    pub fn push_undo(&mut self, address: u64, original: Vec<u8>, patched: Vec<u8>) {
        if original == patched {
            return;
        }
        self.undo_stack.push(UndoEntry {
            address,
            original,
            patched,
        });
        self.revision = next_revision();
    }

    /// Changes whenever the in-memory image changes (patch or undo).
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Fingerprint of the image bytes at open time, independent of its path.
    pub fn image_id(&self) -> u64 {
        self.image_id
    }

    pub(crate) fn cff_notes(
        &self,
    ) -> &std::sync::RwLock<HashMap<u64, (u64, std::sync::Arc<BTreeMap<u64, String>>)>> {
        &self.cff_notes
    }

    pub(crate) fn cff_image(
        &self,
    ) -> &std::sync::RwLock<Option<(u64, std::sync::Arc<crate::cff::run::Image>)>> {
        &self.cff_image
    }

    /// Number of reversible patches currently recorded.
    pub fn undo_len(&self) -> usize {
        self.undo_stack.len()
    }

    /// Revert the most recent patch. Returns Some(address) on success, None if
    /// the stack is empty or the address no longer maps.
    pub fn undo_last(&mut self) -> Option<u64> {
        let entry = self.undo_stack.pop()?;
        self.revision = next_revision();
        let address = entry.address;
        let original = entry.original;
        let offset = self.vaddr_to_offset(address)? as usize;
        if original.len() > self.raw.len().saturating_sub(offset) {
            return None;
        }
        self.raw[offset..offset + original.len()].copy_from_slice(&original);
        Some(address)
    }
}

/// The class and method of a `Java_*` export, undoing the JNI name mangling:
/// `_` separates, `_1` is `_`, `_0xxxx` a UTF-16 unit, and `__` starts the
/// signature of an overloaded method.
fn parse_jni_name(sym: &str) -> (Option<String>, Option<String>) {
    let Some(rest) = sym.strip_prefix("Java_") else {
        return (None, None);
    };
    let mut parts = vec![String::new()];
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        let last = parts.last_mut().expect("never empty");
        if c != '_' {
            last.push(c);
            continue;
        }
        match chars.clone().next() {
            Some('1') => {
                chars.next();
                last.push('_');
            }
            Some('0') => {
                let hex: String = chars.clone().skip(1).take(4).collect();
                match u32::from_str_radix(&hex, 16) {
                    Ok(unit) if hex.len() == 4 => {
                        chars.nth(4);
                        last.push(char::from_u32(unit).unwrap_or('\u{fffd}'));
                    }
                    _ => last.push('_'),
                }
            }
            Some('_') | None => break,
            Some(_) => parts.push(String::new()),
        }
    }
    let method = parts.pop().filter(|name| !name.is_empty());
    if parts.is_empty() || method.is_none() {
        return (None, None);
    }
    (Some(parts.join(".")), method)
}

/// Ends the display name of a function only a `RegisterNatives` table names.
const DYNAMIC_JNI: &str = " [Dynamic JNI]";

/// Whether `text` is a well-formed JNI method signature, `(ILjava/lang/String;)V`.
fn is_jni_signature(text: &str) -> bool {
    fn one(text: &str) -> Option<&str> {
        let element = text.trim_start_matches('[');
        match element.chars().next()? {
            'Z' | 'B' | 'C' | 'S' | 'I' | 'J' | 'F' | 'D' => Some(&element[1..]),
            'L' => element
                .find(';')
                .filter(|end| *end > 1)
                .map(|end| &element[end + 1..]),
            _ => None,
        }
    }
    let Some((mut parameters, result)) =
        text.strip_prefix('(').and_then(|rest| rest.split_once(')'))
    else {
        return false;
    };
    while !parameters.is_empty() {
        match one(parameters) {
            Some(rest) => parameters = rest,
            None => return false,
        }
    }
    result == "V" || one(result) == Some("")
}

/// The method name and signature a `RegisterNatives` table gives this function.
pub fn registered_native(symbol: &SymsDTO) -> Option<(&str, &str)> {
    let name = symbol.jni_method.as_deref()?;
    let signature = symbol.json.as_deref()?;
    is_jni_signature(signature).then_some((name, signature))
}

/// The `RegisterNatives` rows in `syms`: `(address, name, signature)`. A
/// `Java_*` export or an ordinary symbol is not a registration.
pub fn register_native_rows(syms: &[SymsDTO]) -> Vec<(u64, String, String)> {
    syms.iter()
        .filter_map(|symbol| {
            let (name, signature) = registered_native(symbol)?;
            Some((symbol.value, name.to_string(), signature.to_string()))
        })
        .collect()
}

/// Fill in the pointers the loader would write into these sections. In a
/// 64-bit library they are zero in the file and only the relocations hold them.
pub(crate) fn relocate(obj: &object::File, data: &mut [(u64, Vec<u8>)]) {
    let width = if obj.is_64() { 8 } else { 4 };
    let symbol_address = crate::relocs::symbol_addresses(obj);
    data.sort_by_key(|(start, _)| *start);
    for relocation in crate::relocs::read(obj).entries {
        let at = relocation.at;
        let base = if relocation.symbol == 0 {
            // The slot already holds its image-relative address.
            if relocation.addend.is_none() {
                continue;
            }
            0
        } else {
            match symbol_address(relocation.symbol) {
                Some(address) => address,
                None => continue,
            }
        };
        let index = data.partition_point(|(start, _)| *start <= at);
        let Some((start, bytes)) = index.checked_sub(1).and_then(|i| data.get_mut(i)) else {
            continue;
        };
        let offset = (at - *start) as usize;
        if let Some(slot) = offset
            .checked_add(width)
            .and_then(|end| bytes.get_mut(offset..end))
        {
            let addend = relocation.addend.map_or_else(
                || {
                    let mut held = [0u8; 8];
                    held[..width].copy_from_slice(slot);
                    u64::from_le_bytes(held)
                },
                |addend| addend as u64,
            );
            let value = base.wrapping_add(addend);
            slot.copy_from_slice(&value.to_le_bytes()[..width]);
        }
    }
}

pub(crate) fn demangle_name(sym: &str) -> Option<String> {
    if sym.starts_with("_Z") {
        if let Ok(sym_obj) = cpp_demangle::Symbol::new(sym) {
            return Some(sym_obj.demangle().unwrap_or_else(|_| sym.to_string()));
        }
    }
    None
}
