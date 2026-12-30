//! The pointers a loader fills in, in every form an Android library lists them.
//!
//! Besides the plain `REL`/`RELA` tables there are two packed ones: `RELR`, a
//! bitmap of slots that only need the load address added, and Android's own
//! `APS2`, a delta-coded `REL`/`RELA`. Only the dynamic section says where they
//! are for certain: an `APS2` table keeps the section name `.rela.dyn`, so
//! reading that section by its name gives nonsense.

use object::{Object, ObjectSymbol, ObjectSymbolTable, RelocationFlags, RelocationTarget};

const DT_PLTRELSZ: u64 = 2;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_REL: u64 = 17;
const DT_RELSZ: u64 = 18;
const DT_PLTREL: u64 = 20;
const DT_JMPREL: u64 = 23;
const DT_RELRSZ: u64 = 35;
const DT_RELR: u64 = 36;
const DT_ANDROID_REL: u64 = 0x6000_000f;
const DT_ANDROID_RELSZ: u64 = 0x6000_0010;
const DT_ANDROID_RELA: u64 = 0x6000_0011;
const DT_ANDROID_RELASZ: u64 = 0x6000_0012;
const DT_ANDROID_RELR: u64 = 0x6fff_e000;
const DT_ANDROID_RELRSZ: u64 = 0x6fff_e001;

const GROUPED_BY_INFO: i64 = 1;
const GROUPED_BY_OFFSET_DELTA: i64 = 2;
const GROUPED_BY_ADDEND: i64 = 4;
const GROUP_HAS_ADDEND: i64 = 8;

/// One slot the loader writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reloc {
    /// Address of the slot.
    pub at: u64,
    pub r_type: u32,
    /// Index into `.dynsym`; 0 for none.
    pub symbol: u32,
    /// `None` when the slot itself holds the addend (`REL` and `RELR`).
    pub addend: Option<i64>,
}

#[derive(Debug, Default)]
pub struct Relocations {
    pub entries: Vec<Reloc>,
    /// The forms the file uses: `RELR`, `APS2`, `RELA`, `REL`.
    pub formats: Vec<&'static str>,
    /// Why some of them could not be read.
    pub problem: Option<String>,
    /// The section headers list no plain table, so the dynamic section was used.
    pub from_dynamic: bool,
}

/// `PT_DYNAMIC` and the `PT_LOAD` segments its addresses point into.
pub(crate) struct Dynamic {
    pub is64: bool,
    machine: u16,
    tags: Vec<(u64, u64)>,
    /// `(address, file offset, size in the file)`.
    loads: Vec<(u64, u64, u64)>,
    length: usize,
}

fn word_at(raw: &[u8], at: usize, is64: bool) -> Option<u64> {
    if is64 {
        let bytes = raw.get(at..at.checked_add(8)?)?;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    } else {
        let bytes = raw.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?).into())
    }
}

fn half_at(raw: &[u8], at: usize) -> Option<u16> {
    let bytes = raw.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

impl Dynamic {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if !raw.starts_with(b"\x7fELF") || *raw.get(5)? != 1 {
            return None;
        }
        let is64 = *raw.get(4)? == 2;
        let word = |at: usize| word_at(raw, at, is64);
        let table = usize::try_from(word(if is64 { 32 } else { 28 })?).ok()?;
        let size = usize::from(half_at(raw, if is64 { 54 } else { 42 })?);
        let count = usize::from(half_at(raw, if is64 { 56 } else { 44 })?);
        let mut loads = Vec::new();
        let mut dynamic = None;
        for i in 0..count {
            let at = table.checked_add(i.checked_mul(size)?)?;
            let kind = word_at(raw, at, false)?;
            // Elf64_Phdr has p_flags second, Elf32_Phdr near the end.
            let (offset, address, filesz) = if is64 { (8, 16, 32) } else { (4, 8, 16) };
            let offset = word(at.checked_add(offset)?)?;
            let address = word(at.checked_add(address)?)?;
            let filesz = word(at.checked_add(filesz)?)?;
            match kind {
                1 => loads.push((address, offset, filesz)),
                2 => dynamic = Some((offset, filesz)),
                _ => {}
            }
        }
        let (start, size) = dynamic?;
        let width = if is64 { 8 } else { 4 };
        let mut at = usize::try_from(start).ok()?;
        let end = at.checked_add(usize::try_from(size).ok()?)?.min(raw.len());
        let mut tags = Vec::new();
        while at.checked_add(2 * width).is_some_and(|next| next <= end) {
            let (tag, value) = (word(at)?, word(at + width)?);
            // The loader stops here too.
            if tag == 0 {
                break;
            }
            tags.push((tag, value));
            at += 2 * width;
        }
        Some(Self {
            is64,
            machine: half_at(raw, 18)?,
            tags,
            loads,
            length: raw.len(),
        })
    }

    /// Where dynamic symbol `index` is defined, read through `DT_SYMTAB` for
    /// a file without section headers. `None` for one defined elsewhere.
    pub(crate) fn symbol_value(&self, raw: &[u8], index: u32) -> Option<u64> {
        // `Elf64_Sym` and `Elf32_Sym`: entry size, then `st_value` and `st_shndx`.
        let (size, value, section) = if self.is64 { (24, 8, 6) } else { (16, 4, 14) };
        let table = self.offset(self.get(DT_SYMTAB)?)?;
        let at = table.checked_add(usize::try_from(index).ok()?.checked_mul(size)?)?;
        if half_at(raw, at.checked_add(section)?)? == 0 {
            return None;
        }
        word_at(raw, at.checked_add(value)?, self.is64).filter(|&v| v != 0)
    }

    /// The data symbol `index` defined in this file, as `(address, size)`, for
    /// a file without section headers.
    pub(crate) fn data_symbol(&self, raw: &[u8], index: u32) -> Option<(u64, u64)> {
        // `st_info`, whose low half is the type, and `st_size`.
        let (size, info, length) = if self.is64 { (24, 4, 16) } else { (16, 12, 8) };
        let table = self.offset(self.get(DT_SYMTAB)?)?;
        let at = table.checked_add(usize::try_from(index).ok()?.checked_mul(size)?)?;
        if raw.get(at.checked_add(info)?)? & 0xf != 1 {
            return None;
        }
        let address = self.symbol_value(raw, index)?;
        let length = word_at(raw, at.checked_add(length)?, self.is64).filter(|&v| v != 0)?;
        Some((address, length))
    }

    /// The value of a tag; the last one counts, as in the loader.
    pub fn get(&self, tag: u64) -> Option<u64> {
        self.tags
            .iter()
            .rev()
            .find(|(known, _)| *known == tag)
            .map(|(_, value)| *value)
    }

    /// Where an address is in the file.
    pub fn offset(&self, address: u64) -> Option<usize> {
        self.loads
            .iter()
            .find(|(start, _, size)| {
                address
                    .checked_sub(*start)
                    .is_some_and(|inside| inside < *size)
            })
            .and_then(|(start, offset, _)| (address - start).checked_add(*offset))
            .and_then(|offset| usize::try_from(offset).ok())
            .filter(|offset| *offset < self.length)
    }

    /// The table two tags describe: `None` when the file has none.
    fn table<'a>(
        &self,
        raw: &'a [u8],
        address: u64,
        size: u64,
    ) -> Option<Result<&'a [u8], String>> {
        let address = self.get(address)?;
        let size = self.get(size).unwrap_or(0);
        if size == 0 {
            return None;
        }
        let bytes = self
            .offset(address)
            .zip(usize::try_from(size).ok())
            .and_then(|(start, size)| raw.get(start..start.checked_add(size)?));
        Some(bytes.ok_or_else(|| format!("the table at {address:#x} is outside the file")))
    }

    /// The type that only adds the load address.
    fn relative(&self) -> Option<u32> {
        match self.machine {
            183 => Some(1027), // R_AARCH64_RELATIVE
            40 => Some(23),    // R_ARM_RELATIVE
            62 | 3 => Some(8), // R_X86_64_RELATIVE, R_386_RELATIVE
            _ => None,
        }
    }

    fn info(&self, info: u64) -> (u32, u32) {
        if self.is64 {
            ((info >> 32) as u32, info as u32)
        } else {
            ((info >> 8) as u32 & 0x00ff_ffff, info as u32 & 0xff)
        }
    }

    /// Slots a file of this size can hold. A packed table can claim billions in
    /// a few bytes, so the count it gives is not one to trust.
    fn limit(&self) -> usize {
        self.length / if self.is64 { 8 } else { 4 }
    }
}

fn plain(dynamic: &Dynamic, table: &[u8], explicit: bool, out: &mut Vec<Reloc>) {
    let width = if dynamic.is64 { 8 } else { 4 };
    let stride = width * if explicit { 3 } else { 2 };
    for entry in table.chunks_exact(stride) {
        let word = |index: usize| word_at(entry, index * width, dynamic.is64).unwrap_or(0);
        let (symbol, r_type) = dynamic.info(word(1));
        out.push(Reloc {
            at: word(0),
            r_type,
            symbol,
            addend: explicit.then(|| {
                if dynamic.is64 {
                    word(2) as i64
                } else {
                    i64::from(word(2) as u32 as i32)
                }
            }),
        });
    }
}

/// An even word is a slot; an odd one marks which of the slots after the last
/// one covered also belong, one bit each.
fn relr(dynamic: &Dynamic, table: &[u8], out: &mut Vec<Reloc>) -> Result<(), String> {
    let r_type = dynamic
        .relative()
        .ok_or("RELR on a processor that is not supported")?;
    let width = if dynamic.is64 { 8usize } else { 4 };
    let limit = out.len() + dynamic.limit();
    let mut base = 0u64;
    let mut push = |at: u64| {
        if out.len() >= limit {
            return Err("RELR lists more slots than the file can hold".to_string());
        }
        out.push(Reloc {
            at,
            r_type,
            symbol: 0,
            addend: None,
        });
        Ok(())
    };
    for entry in table.chunks_exact(width) {
        let word = word_at(entry, 0, dynamic.is64).unwrap_or(0);
        if word & 1 == 0 {
            push(word)?;
            base = word.wrapping_add(width as u64);
            continue;
        }
        let mut bits = word >> 1;
        let mut at = base;
        while bits != 0 {
            if bits & 1 != 0 {
                push(at)?;
            }
            bits >>= 1;
            at = at.wrapping_add(width as u64);
        }
        base = base.wrapping_add((width * 8 - 1) as u64 * width as u64);
    }
    Ok(())
}

struct Sleb<'a>(std::slice::Iter<'a, u8>);

impl Sleb<'_> {
    fn next(&mut self) -> Result<i64, String> {
        let mut value = 0i64;
        let mut shift = 0;
        loop {
            let byte = *self.0.next().ok_or("the APS2 table ends early")?;
            if shift < 64 {
                value |= i64::from(byte & 0x7f) << shift;
            }
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    value |= -1 << shift;
                }
                return Ok(value);
            }
            if shift > 70 {
                return Err("the APS2 table holds a number that is too long".to_string());
            }
        }
    }
}

/// Groups of entries that share what they have in common, the rest as
/// differences (bionic's `linker_reloc_iterators.h`).
fn aps2(
    dynamic: &Dynamic,
    table: &[u8],
    explicit: bool,
    out: &mut Vec<Reloc>,
) -> Result<(), String> {
    let body = table
        .strip_prefix(b"APS2")
        .ok_or("the packed table does not start with APS2")?;
    let mut numbers = Sleb(body.iter());
    let total = numbers.next()?;
    let total = usize::try_from(total)
        .ok()
        .filter(|total| *total <= dynamic.limit())
        .ok_or_else(|| format!("APS2 claims {total} entries, more than the file can hold"))?;
    let mut at = numbers.next()? as u64;
    let mut addend = 0i64;
    let mut read = 0usize;
    while read < total {
        let size = numbers.next()?;
        let size = usize::try_from(size)
            .ok()
            .filter(|size| *size > 0 && *size <= total - read)
            .ok_or_else(|| format!("APS2 has a group of {size} entries"))?;
        let flags = numbers.next()?;
        let delta = (flags & GROUPED_BY_OFFSET_DELTA != 0)
            .then(|| numbers.next())
            .transpose()?;
        let info = (flags & GROUPED_BY_INFO != 0)
            .then(|| numbers.next())
            .transpose()?;
        let has_addend = flags & GROUP_HAS_ADDEND != 0;
        if has_addend && !explicit {
            return Err("APS2 has addends in a table without them".to_string());
        }
        if !has_addend {
            addend = 0;
        } else if flags & GROUPED_BY_ADDEND != 0 {
            addend = addend.wrapping_add(numbers.next()?);
        }
        for _ in 0..size {
            at = at.wrapping_add(match delta {
                Some(delta) => delta,
                None => numbers.next()?,
            } as u64);
            let info = match info {
                Some(info) => info,
                None => numbers.next()?,
            };
            if has_addend && flags & GROUPED_BY_ADDEND == 0 {
                addend = addend.wrapping_add(numbers.next()?);
            }
            let (symbol, r_type) = dynamic.info(info as u64);
            out.push(Reloc {
                at: if dynamic.is64 {
                    at
                } else {
                    u64::from(at as u32)
                },
                r_type,
                symbol,
                addend: explicit.then_some(addend),
            });
        }
        read += size;
    }
    Ok(())
}

fn raw_of<'a>(obj: &object::File<'a>) -> &'a [u8] {
    match obj {
        object::File::Elf32(file) => file.data(),
        object::File::Elf64(file) => file.data(),
        _ => &[],
    }
}

/// Every dynamic relocation of a library, the packed ones first, as the loader
/// applies them.
pub fn read(obj: &object::File) -> Relocations {
    let raw = raw_of(obj);
    let mut out = Relocations::default();
    let dynamic = Dynamic::parse(raw);
    if let Some(dynamic) = &dynamic {
        for (format, address, size) in [
            ("RELR", DT_RELR, DT_RELRSZ),
            ("RELR", DT_ANDROID_RELR, DT_ANDROID_RELRSZ),
            ("APS2", DT_ANDROID_REL, DT_ANDROID_RELSZ),
            ("APS2", DT_ANDROID_RELA, DT_ANDROID_RELASZ),
        ] {
            let Some(table) = dynamic.table(raw, address, size) else {
                continue;
            };
            if !out.formats.contains(&format) {
                out.formats.push(format);
            }
            let result = table.and_then(|table| match format {
                "RELR" => relr(dynamic, table, &mut out.entries),
                _ => aps2(dynamic, table, address == DT_ANDROID_RELA, &mut out.entries),
            });
            if let Err(error) = result {
                out.problem.get_or_insert(format!("{format}: {error}"));
            }
        }
    }
    let packed = out.entries.len();
    for (at, relocation) in obj.dynamic_relocations().into_iter().flatten() {
        let RelocationFlags::Elf { r_type } = relocation.flags() else {
            continue;
        };
        let symbol = match relocation.target() {
            RelocationTarget::Symbol(index) => index.0 as u32,
            _ => 0,
        };
        out.entries.push(Reloc {
            at,
            r_type: r_type.0,
            symbol,
            addend: (!relocation.has_implicit_addend()).then(|| relocation.addend()),
        });
    }
    if let (true, Some(dynamic)) = (out.entries.len() == packed, &dynamic) {
        let mut seen = Vec::new();
        for (address, size, explicit) in [
            (DT_RELA, DT_RELASZ, true),
            (DT_REL, DT_RELSZ, false),
            (
                DT_JMPREL,
                DT_PLTRELSZ,
                dynamic.get(DT_PLTREL).unwrap_or(DT_RELA) == DT_RELA,
            ),
        ] {
            let table = (dynamic.get(address), dynamic.get(size));
            if let Some(Ok(bytes)) = dynamic.table(raw, address, size) {
                if !seen.contains(&table) {
                    seen.push(table);
                    plain(dynamic, bytes, explicit, &mut out.entries);
                }
            }
        }
        out.from_dynamic = out.entries.len() > packed;
    }
    for (format, explicit) in [("RELA", true), ("REL", false)] {
        if out.entries[packed..]
            .iter()
            .any(|entry| entry.addend.is_some() == explicit)
        {
            out.formats.push(format);
        }
    }
    out
}

/// Where the symbol of a relocation is defined in this file, by its index in
/// `.dynsym`, with section headers or without. `None` for an import.
pub(crate) fn symbol_addresses<'a>(obj: &'a object::File<'a>) -> impl Fn(u32) -> Option<u64> + 'a {
    let table = obj.dynamic_symbol_table();
    let raw = raw_of(obj);
    let dynamic = if table.is_none() {
        Dynamic::parse(raw)
    } else {
        None
    };
    move |index| match &table {
        Some(table) => table
            .symbol_by_index(object::SymbolIndex(index as usize))
            .ok()
            .map(|symbol| symbol.address())
            .filter(|&address| address != 0),
        None => dynamic.as_ref()?.symbol_value(raw, index),
    }
}

/// What the loader does to a patch of `length` bytes at `address`, when it
/// writes a slot there.
pub fn effect_on_patch(raw: &[u8], address: u64, length: usize) -> Option<String> {
    let obj = object::File::parse(raw).ok()?;
    let width = if obj.is_64() { 8 } else { 4 };
    let end = address.saturating_add(length as u64);
    let hit = read(&obj)
        .entries
        .into_iter()
        .find(|entry| entry.at < end && address < entry.at.saturating_add(width))?;
    let defined = obj
        .dynamic_symbol_table()
        .and_then(|table| {
            table
                .symbol_by_index(object::SymbolIndex(hit.symbol as usize))
                .ok()
        })
        .is_some();
    Some(if hit.addend.is_some() {
        format!(
            "the loader writes a pointer to {:#x} when the library is loaded, so this patch will be lost: its value comes from the relocation table",
            hit.at
        )
    } else if hit.symbol != 0 && defined {
        format!(
            "the loader writes the address of a symbol to {:#x} when the library is loaded, so this patch may be lost",
            hit.at
        )
    } else {
        format!(
            "the loader adds the load address to the pointer at {:#x}, so write an address inside this library",
            hit.at
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dynamic(is64: bool, machine: u16) -> Dynamic {
        Dynamic {
            is64,
            machine,
            tags: Vec::new(),
            loads: Vec::new(),
            length: 4096,
        }
    }

    fn slots(entries: &[Reloc]) -> Vec<u64> {
        entries.iter().map(|entry| entry.at).collect()
    }

    #[test]
    fn relr_bitmaps_cover_the_slots_after_the_last_address() {
        // A slot, a bitmap with its first, third and last bit, a second bitmap.
        let table: Vec<u8> = [0x1000u64, 1 << 63 | 0b1010 | 1, 0b11]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        let mut out = Vec::new();
        relr(&dynamic(true, 183), &table, &mut out).unwrap();
        assert_eq!(
            slots(&out),
            [0x1000, 0x1008, 0x1018, 0x1008 + 62 * 8, 0x1008 + 63 * 8]
        );
        assert!(out.iter().all(|e| e.r_type == 1027 && e.addend.is_none()));

        let table: Vec<u8> = [0x1000u32, 0x8000_0003, 0b11]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        let mut out = Vec::new();
        relr(&dynamic(false, 40), &table, &mut out).unwrap();
        assert_eq!(
            slots(&out),
            [0x1000, 0x1004, 0x1004 + 30 * 4, 0x1004 + 31 * 4]
        );
    }

    #[test]
    fn aps2_groups_share_deltas_infos_and_addends() {
        let mut table = b"APS2".to_vec();
        table.extend([
            5, 0x80, 0x20, // five entries, offset 0x1000
            2, 11, 8, 0x83, 0x08, 0x10, 0x70, // delta 8, info 1027; addends 16, -16
            2, 15, 8, 0x83, 0x08, 5, // the same, one addend for both
            1, 0, 0x18, 0x81, 0x82, 0x80, 0x80, 0x20, // on its own, no addend
        ]);
        let mut out = Vec::new();
        aps2(&dynamic(true, 183), &table, true, &mut out).unwrap();
        assert_eq!(slots(&out), [0x1008, 0x1010, 0x1018, 0x1020, 0x1038]);
        let addends: Vec<_> = out.iter().map(|e| e.addend.unwrap()).collect();
        assert_eq!(addends, [16, 0, 5, 5, 0]);
        assert_eq!((out[4].symbol, out[4].r_type), (2, 257));
    }

    #[test]
    fn hostile_tables_are_refused_without_the_work_they_ask_for() {
        let arm64 = dynamic(true, 183);
        let mut out = Vec::new();
        // 2^34 entries in twelve bytes.
        let mut table = b"APS2".to_vec();
        table.extend([0x80, 0x80, 0x80, 0x80, 0xc0, 0x00, 0, 0]);
        let error = aps2(&arm64, &table, true, &mut out).unwrap_err();
        assert!(error.contains("more than the file can hold"), "{error}");
        for bad in [
            &b"APS2"[..],
            b"RELA\0\0",
            b"APS2\x02\0\0",
            b"APS2\x02\0\x7f",
            b"APS2\x01\0\x01\x08",
            b"APS2\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
        ] {
            assert!(aps2(&arm64, bad, true, &mut out).is_err(), "{bad:?}");
        }
        assert!(out.is_empty());
        let full = vec![0xff; 4096];
        assert!(relr(&arm64, &full, &mut out).is_err());
        assert_eq!(out.len(), arm64.limit());
    }
}
