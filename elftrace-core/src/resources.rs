//! `resources.arsc`: the compiled resource table inside every built APK.
//!
//! Only what resolving a manifest attribute needs is decoded — the global
//! string pool and each package's type chunks — because `android:label` and
//! `android:icon` are usually `@0x7f…` references whose text lives here. Every
//! offset, count and length is taken from the file, so each one is checked
//! against the buffer before use.

use std::collections::BTreeMap;

const RES_STRING_POOL: u16 = 0x0001;
const RES_TABLE: u16 = 0x0002;
const RES_TABLE_PACKAGE: u16 = 0x0200;
const RES_TABLE_TYPE: u16 = 0x0201;
const RES_TABLE_TYPE_SPEC: u16 = 0x0202;

const FLAG_SPARSE: u8 = 0x01;
const FLAG_OFFSET16: u8 = 0x02;

const ENTRY_FLAG_COMPLEX: u16 = 0x0001;
/// Android 14's 8-byte entry: the key is the first field and the value's type
/// sits in the high byte of the flags.
const ENTRY_FLAG_COMPACT: u16 = 0x0008;

const TYPE_NULL: u8 = 0x00;
const TYPE_REFERENCE: u8 = 0x01;
const TYPE_ATTRIBUTE: u8 = 0x02;
const TYPE_DIMENSION: u8 = 0x05;
const TYPE_FRACTION: u8 = 0x06;
const TYPE_DYNAMIC_REFERENCE: u8 = 0x07;
const TYPE_DYNAMIC_ATTRIBUTE: u8 = 0x08;
const TYPE_STRING: u8 = 0x03;
const TYPE_FLOAT: u8 = 0x04;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;
const TYPE_FIRST_COLOR: u8 = 0x1c;
const TYPE_LAST_COLOR: u8 = 0x1f;

/// Bag items kept per table. Entries can overlap in a hostile file, so without
/// a budget a small table could name the same large bag 65 536 times.
const MAX_BAG_ITEMS: usize = 1_000_000;

/// A resolved resource value. `Unknown` keeps the raw type and data for the
/// value kinds this module does not interpret.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "lowercase")]
pub enum Value {
    Str(String),
    Ref(u32),
    Int(i64),
    Bool(bool),
    Float(f32),
    /// `#aarrggbb`.
    Color(String),
    /// With its unit, e.g. `16dp`.
    Dimension(String),
    /// `50%`, or `50%p` when it is a fraction of the parent.
    Fraction(String),
    /// A theme attribute (`?attr/…`) that only the running theme resolves.
    Attribute(u32),
    /// A style, array, plural or attribute definition.
    Bag(Bag),
    Unknown {
        kind: u8,
        data: u32,
    },
}

/// A resource made of several values.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Bag {
    /// The style this one inherits from.
    pub parent: Option<u32>,
    pub items: Vec<BagItem>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct BagItem {
    /// The raw key: an attribute id in a style, a position in an array, a
    /// quantity in a plural. [`Table::item_name`] puts it in words.
    pub key: u32,
    pub value: Value,
}

/// A resource's name, as `type/entry` under its package.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Name {
    pub package: String,
    pub type_name: String,
    pub name: String,
}

impl Value {
    /// A one-line human form: the text of a string, `@0x…` for a reference,
    /// the number for an integer, and `type …/data …` for what is not
    /// interpreted.
    pub fn display(&self) -> String {
        match self {
            Value::Str(text) => text.clone(),
            Value::Ref(id) => format!("@0x{id:08x}"),
            Value::Int(value) => value.to_string(),
            Value::Bool(value) => value.to_string(),
            Value::Float(value) => value.to_string(),
            Value::Color(text) | Value::Dimension(text) | Value::Fraction(text) => text.clone(),
            Value::Attribute(id) => format!("?0x{id:08x}"),
            Value::Bag(bag) => format!("{} items", bag.items.len()),
            Value::Unknown { kind, data } => format!("type 0x{kind:02x} data 0x{data:08x}"),
        }
    }
}

/// One named resource and its resolved default value.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Resource {
    pub id: u32,
    pub package: String,
    pub type_name: String,
    pub name: String,
    pub value: Option<Value>,
}

/// The parts of `resources.arsc` a lookup needs.
#[derive(Debug, Clone, Default)]
pub struct Table {
    strings: Vec<String>,
    /// Full resource id -> candidate values in this order: the default
    /// configuration first, then every other configuration as stored.
    entries: BTreeMap<u32, Vec<Value>>,
    /// Full resource id -> its `type/entry` name, when the package carries the
    /// type and key string pools that name it.
    names: BTreeMap<u32, Name>,
    bag_items: usize,
}

impl Table {
    /// What a bag item's key stands for: the position in an array, the
    /// quantity of a plural, `^…` for the limits of an attribute definition,
    /// otherwise the `type/name` of the attribute or id. An id the table does
    /// not name (a framework attribute) stays `0x01010098`.
    pub fn item_name(&self, key: u32) -> String {
        const INTERNAL: [&str; 10] = [
            "^type", "^min", "^max", "^l10n", "other", "zero", "one", "two", "few", "many",
        ];
        match key {
            0x0100_0000..=0x0100_0009 => INTERNAL[(key & 0xF) as usize].to_string(),
            0x0200_0000..=0x0200_FFFF => (key & 0xFFFF).to_string(),
            _ => match (self.names.get(&key), crate::axml::framework_name(key)) {
                (Some(name), _) => format!("{}/{}", name.type_name, name.name),
                (None, Some(name)) => format!("android:{name}"),
                (None, None) => format!("0x{key:08x}"),
            },
        }
    }

    /// The value of a resource id, following references (at most eight hops so
    /// a cyclic table cannot loop). The default configuration wins when a
    /// resource has several.
    pub fn get(&self, id: u32) -> Option<Value> {
        let mut current = id;
        for _ in 0..8 {
            let value = self.entries.get(&current)?.first()?.clone();
            match value {
                Value::Ref(next) if next != 0 && next != current => current = next,
                other => return Some(other),
            }
        }
        self.entries.get(&current)?.first().cloned()
    }

    /// The value of a resource id when it ends up as a string (a label, a file
    /// path). Non-string values yield `None`.
    pub fn text(&self, id: u32) -> Option<String> {
        match self.get(id)? {
            Value::Str(text) => Some(text),
            _ => None,
        }
    }

    /// The global string pool, in table order.
    pub fn strings(&self) -> &[String] {
        &self.strings
    }

    /// How many package/type/entry records parsed.
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// The `type/entry` name behind a resource id, when the table names it.
    pub fn name_of(&self, id: u32) -> Option<&Name> {
        self.names.get(&id)
    }

    /// The full id of `type/entry` in any package, e.g. `("string", "app_name")`.
    pub fn id_of(&self, type_name: &str, entry: &str) -> Option<u32> {
        self.names
            .iter()
            .find(|(_, name)| name.type_name == type_name && name.name == entry)
            .map(|(id, _)| *id)
    }

    /// Named resources, ordered by id. `search` matches the `type/entry` text
    /// case-insensitively; `type_filter` keeps one resource type. Only the
    /// first `limit` matches are returned.
    pub fn list(
        &self,
        search: Option<&str>,
        type_filter: Option<&str>,
        limit: usize,
    ) -> Vec<Resource> {
        let needle = search.map(|text| text.to_lowercase());
        let mut found = Vec::new();
        for (id, name) in &self.names {
            if let Some(kind) = type_filter {
                if name.type_name != kind {
                    continue;
                }
            }
            if let Some(needle) = &needle {
                let haystack = format!("{}/{}", name.type_name, name.name).to_lowercase();
                if !haystack.contains(needle.as_str()) {
                    continue;
                }
            }
            found.push(Resource {
                id: *id,
                package: name.package.clone(),
                type_name: name.type_name.clone(),
                name: name.name.clone(),
                value: self.get(*id),
            });
            if found.len() >= limit {
                break;
            }
        }
        found
    }

    /// How many resources of each type the table names, e.g. `("string", 412)`.
    pub fn type_counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for name in self.names.values() {
            *counts.entry(name.type_name.clone()).or_insert(0) += 1;
        }
        counts
    }
}

/// Parse a `resources.arsc` buffer. Only a broken table header is an error:
/// damage inside a pool, a package or an entry costs that part alone, because
/// a table with one bad string still resolves on a device.
pub fn parse(bytes: &[u8]) -> Result<Table, String> {
    if u16_at(bytes, 0) != Some(RES_TABLE) {
        return Err("not a resource table (no RES_TABLE header)".to_string());
    }
    let header = u16_at(bytes, 2).ok_or("the table header is truncated")? as usize;
    let size = u32_at(bytes, 4).ok_or("the table header is truncated")? as usize;
    let end = size.min(bytes.len());
    if header < 12 || header > end {
        return Err("the table header size is out of range".to_string());
    }

    let mut table = Table::default();
    let mut at = header;
    while at + 8 <= end {
        let kind = u16_at(bytes, at).unwrap_or(0);
        let chunk_size = u32_at(bytes, at + 4).unwrap_or(0) as usize;
        if chunk_size < 8 || at.saturating_add(chunk_size) > end {
            break;
        }
        let chunk_end = at + chunk_size;
        match kind {
            RES_STRING_POOL => {
                if let Some(strings) = string_pool(bytes, at, chunk_end) {
                    table.strings = strings;
                }
            }
            // A damaged package is skipped; the others still answer.
            RES_TABLE_PACKAGE => {
                let _ = package(bytes, at, chunk_end, &mut table);
            }
            _ => {}
        }
        at = chunk_end;
    }
    Ok(table)
}

fn package(bytes: &[u8], at: usize, end: usize, table: &mut Table) -> Result<(), String> {
    let header = u16_at(bytes, at + 2).ok_or("a package header is truncated")? as usize;
    let id = u32_at(bytes, at + 8).ok_or("a package header is truncated")?;
    if header < 12 || header > end - at {
        return Err("the package header size is out of range".to_string());
    }
    let package_name = utf16_name(bytes, at + 12);
    // The type and key string pools are found through two offsets from the
    // package chunk start. They are what turn an entry index into a name.
    let type_names = pool_field(bytes, at, 268, header, end);
    let keys = pool_field(bytes, at, 276, header, end);
    let mut cursor = at + header;
    while cursor + 8 <= end {
        let kind = u16_at(bytes, cursor).unwrap_or(0);
        let chunk_size = u32_at(bytes, cursor + 4).unwrap_or(0) as usize;
        if chunk_size < 8 || cursor.saturating_add(chunk_size) > end {
            break;
        }
        if kind == RES_TABLE_TYPE {
            let pools = Pools {
                package: &package_name,
                type_names: &type_names,
                keys: &keys,
            };
            type_chunk(bytes, cursor, cursor + chunk_size, id, &pools, table);
        }
        cursor += chunk_size;
    }
    Ok(())
}

/// A package name: 128 UTF-16 code units, NUL-padded.
fn utf16_name(bytes: &[u8], at: usize) -> String {
    let units: Vec<u16> = (0..128)
        .filter_map(|index| u16_at(bytes, at + index * 2))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// The string pool a package header field points at, or an empty list when the
/// header is too small to carry the field or the pool does not parse.
fn pool_field(bytes: &[u8], at: usize, field: usize, header: usize, end: usize) -> Vec<String> {
    if header < field + 4 {
        return Vec::new();
    }
    u32_at(bytes, at + field)
        .and_then(|offset| at.checked_add(offset as usize))
        .filter(|pool| *pool <= end)
        .and_then(|pool| string_pool(bytes, pool, end))
        .unwrap_or_default()
}

/// The name pools a package carries, used to turn entry indices into names.
struct Pools<'a> {
    package: &'a str,
    type_names: &'a [String],
    keys: &'a [String],
}

/// Decode one type chunk. Entries are keyed by `(package << 24 | type << 16 |
/// index)`, which is exactly the id a manifest attribute carries.
fn type_chunk(
    bytes: &[u8],
    at: usize,
    end: usize,
    package_id: u32,
    pools: &Pools,
    table: &mut Table,
) {
    let (Some(header), Some(type_id), Some(flags)) = (
        u16_at(bytes, at + 2),
        bytes.get(at + 8).copied(),
        bytes.get(at + 9).copied(),
    ) else {
        return;
    };
    let header = header as usize;
    let (Some(entry_count), Some(entries_start)) = (u32_at(bytes, at + 12), u32_at(bytes, at + 16))
    else {
        return;
    };
    let header_end = at.saturating_add(header);
    if header < 24 || header_end > end {
        return;
    }
    let entries_base = match at.checked_add(entries_start as usize) {
        Some(base) if base <= end => base,
        _ => return,
    };
    // A configuration whose fields are all zero (after its size word) is the
    // default one; Android picks it unless a device qualifier matches better.
    let is_default = bytes
        .get(at + 24..header_end)
        .map(|rest| rest.iter().all(|b| *b == 0))
        .unwrap_or(false);

    // A malformed chunk can carry type_id 0; do not subtract below zero.
    let type_name = (type_id as usize)
        .checked_sub(1)
        .and_then(|index| pools.type_names.get(index))
        .cloned();
    let mut record = |index: usize, offset: usize| {
        let id = (package_id << 24) | ((type_id as u32) << 16) | index as u32;
        if let (Some(type_name), Some(key)) = (&type_name, entry_key(bytes, entries_base, offset)) {
            if let Some(name) = pools.keys.get(key as usize) {
                table.names.insert(
                    id,
                    Name {
                        package: pools.package.to_string(),
                        type_name: type_name.clone(),
                        name: name.clone(),
                    },
                );
            }
        }
        // Only the first value of a resource is ever answered, so a bag of
        // another configuration is not worth its memory.
        let bag_wanted = is_default || !table.entries.contains_key(&id);
        let value = entry_value(bytes, entries_base, offset, end, table, bag_wanted);
        let Some(value) = value else { return };
        if let Value::Bag(bag) = &value {
            table.bag_items += bag.items.len();
        }
        if matches!(
            value,
            Value::Unknown {
                kind: TYPE_NULL,
                ..
            }
        ) {
            return;
        }
        let slot = table.entries.entry(id).or_default();
        if is_default || slot.is_empty() {
            slot.insert(0, value);
        } else {
            slot.push(value);
        }
    };

    let table_start = header_end;
    let available = entries_base.saturating_sub(table_start);
    let count = entry_count as usize;

    if flags & FLAG_SPARSE != 0 {
        let pairs = count.min(available / 4);
        for pair in 0..pairs {
            let base = table_start + pair * 4;
            let (Some(index), Some(offset)) = (u16_at(bytes, base), u16_at(bytes, base + 2)) else {
                return;
            };
            if index == 0xFFFF {
                return;
            }
            record(index as usize, offset as usize * 4);
        }
    } else if flags & FLAG_OFFSET16 != 0 {
        let slots = count.min(available / 2);
        for index in 0..slots {
            let Some(offset) = u16_at(bytes, table_start + index * 2) else {
                return;
            };
            if offset == 0xFFFF {
                continue;
            }
            record(index, offset as usize * 4);
        }
    } else {
        let slots = count.min(available / 4);
        for index in 0..slots {
            let Some(offset) = u32_at(bytes, table_start + index * 4) else {
                return;
            };
            if offset == u32::MAX {
                continue;
            }
            record(index, offset as usize);
        }
    }
}

/// The key-pool index an entry carries: that index is the entry's name.
fn entry_key(bytes: &[u8], entries_base: usize, offset: usize) -> Option<u32> {
    let entry_at = entries_base.checked_add(offset)?;
    let flags = u16_at(bytes, entry_at.checked_add(2)?)?;
    if flags & ENTRY_FLAG_COMPACT != 0 {
        return u16_at(bytes, entry_at).map(u32::from);
    }
    u32_at(bytes, entry_at + 4)
}

/// The value of one entry, or `None` for a bag the caller has no use for and
/// for anything whose offsets point outside the chunk.
fn entry_value(
    bytes: &[u8],
    entries_base: usize,
    offset: usize,
    end: usize,
    table: &Table,
    bag_wanted: bool,
) -> Option<Value> {
    let entry_at = entries_base.checked_add(offset)?;
    if entry_at.checked_add(8)? > end {
        return None;
    }
    let entry_size = u16_at(bytes, entry_at)? as usize;
    let entry_flags = u16_at(bytes, entry_at + 2)?;
    if entry_flags & ENTRY_FLAG_COMPACT != 0 {
        let kind = (entry_flags >> 8) as u8;
        return Some(simple_value(kind, u32_at(bytes, entry_at + 4)?, table));
    }
    if entry_flags & ENTRY_FLAG_COMPLEX != 0 {
        if !bag_wanted {
            return None;
        }
        return bag(bytes, entry_at, entry_size, end, table).map(Value::Bag);
    }
    let value_at = entry_at + entry_size;
    if entry_size < 8 || value_at + 8 > end {
        return None;
    }
    let kind = *bytes.get(value_at + 3)?;
    Some(simple_value(kind, u32_at(bytes, value_at + 4)?, table))
}

/// A `ResTable_map_entry`: the parent and the item count follow the plain
/// entry, and every item is a key and a `Res_value`.
fn bag(bytes: &[u8], at: usize, size: usize, end: usize, table: &Table) -> Option<Bag> {
    if size < 16 || at.checked_add(size)? > end {
        return None;
    }
    let parent = u32_at(bytes, at + 8)?;
    let count = u32_at(bytes, at + 12)? as usize;
    let first = at + size;
    if count > (end - first) / 12 || table.bag_items + count > MAX_BAG_ITEMS {
        return None;
    }
    let items = (0..count)
        .map(|index| {
            let at = first + index * 12;
            Some(BagItem {
                key: u32_at(bytes, at)?,
                value: simple_value(*bytes.get(at + 7)?, u32_at(bytes, at + 8)?, table),
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Bag {
        parent: (parent != 0).then_some(parent),
        items,
    })
}

/// A `Res_value` by its type byte and data word.
fn simple_value(kind: u8, data: u32, table: &Table) -> Value {
    match kind {
        TYPE_STRING => match table.strings.get(data as usize) {
            Some(text) => Value::Str(text.clone()),
            None => Value::Unknown { kind, data },
        },
        TYPE_REFERENCE | TYPE_DYNAMIC_REFERENCE => Value::Ref(data),
        TYPE_ATTRIBUTE | TYPE_DYNAMIC_ATTRIBUTE => Value::Attribute(data),
        TYPE_INT_DEC | TYPE_INT_HEX => Value::Int(data as i32 as i64),
        TYPE_INT_BOOLEAN => Value::Bool(data != 0),
        TYPE_FLOAT => Value::Float(f32::from_bits(data)),
        TYPE_FIRST_COLOR..=TYPE_LAST_COLOR => Value::Color(format!("#{data:08x}")),
        TYPE_DIMENSION => match ["px", "dp", "sp", "pt", "in", "mm"].get((data & 0xF) as usize) {
            Some(unit) => Value::Dimension(format!("{}{unit}", complex(data))),
            None => Value::Unknown { kind, data },
        },
        TYPE_FRACTION => match data & 0xF {
            0 => Value::Fraction(format!("{}%", complex(data) * 100.0)),
            1 => Value::Fraction(format!("{}%p", complex(data) * 100.0)),
            _ => Value::Unknown { kind, data },
        },
        other => Value::Unknown { kind: other, data },
    }
}

/// The number in a dimension or fraction: a signed 24-bit mantissa whose
/// binary point the radix field places.
fn complex(data: u32) -> f32 {
    let scale = [1.0, 1.0 / 128.0, 1.0 / 32768.0, 1.0 / 8_388_608.0][(data >> 4 & 3) as usize];
    ((data as i32) >> 8) as f32 * scale
}

/// Decode a `ResStringPool`. Both encodings Android writes are handled: UTF-16
/// (the default) and UTF-8 (flagged), including their two-byte lengths. A
/// string that cannot be read becomes an empty one so the indices of the rest
/// stay right.
fn string_pool(bytes: &[u8], at: usize, end: usize) -> Option<Vec<String>> {
    if u16_at(bytes, at)? != RES_STRING_POOL {
        return None;
    }
    let header = u16_at(bytes, at + 2)? as usize;
    let count = u32_at(bytes, at + 8)? as usize;
    let flags = u32_at(bytes, at + 16)?;
    let strings_start = u32_at(bytes, at + 20)? as usize;
    let utf8 = flags & (1 << 8) != 0;
    if header < 28 || at + header > end {
        return None;
    }
    // An empty pool may leave `strings_start` at zero.
    if count == 0 {
        return Some(Vec::new());
    }
    let data = at.checked_add(strings_start)?;
    let offsets_end = at.checked_add(header)?.checked_add(count.checked_mul(4)?)?;
    if data > end || offsets_end > data {
        return None;
    }
    let read = |index: usize| -> Option<String> {
        let offset = u32_at(bytes, at + header + index * 4)? as usize;
        let start = data.checked_add(offset)?;
        if utf8 {
            utf8_string(bytes, start, end)
        } else {
            utf16_string(bytes, start, end)
        }
    };
    Some(
        (0..count)
            .map(|index| read(index).unwrap_or_default())
            .collect(),
    )
}

fn utf8_string(bytes: &[u8], at: usize, end: usize) -> Option<String> {
    let (_, after_chars) = length8(bytes, at, end)?;
    let (byte_len, after_len) = length8(bytes, after_chars, end)?;
    let stop = after_len.checked_add(byte_len)?;
    if stop > end {
        return None;
    }
    Some(String::from_utf8_lossy(bytes.get(after_len..stop)?).into_owned())
}

fn length8(bytes: &[u8], at: usize, end: usize) -> Option<(usize, usize)> {
    let first = *bytes.get(at)?;
    if first & 0x80 == 0 {
        return Some((first as usize, at + 1));
    }
    let second = *bytes.get(at + 1)?;
    let len = (((first & 0x7F) as usize) << 8) | second as usize;
    if at + 2 > end {
        return None;
    }
    Some((len, at + 2))
}

fn utf16_string(bytes: &[u8], at: usize, end: usize) -> Option<String> {
    let first = u16_at(bytes, at)? as usize;
    let (units, data_at) = if first & 0x8000 != 0 {
        let second = u16_at(bytes, at + 2)? as usize;
        (((first & 0x7FFF) << 16) | second, at + 4)
    } else {
        (first, at + 2)
    };
    let stop = data_at.checked_add(units.checked_mul(2)?)?;
    if stop > end {
        return None;
    }
    let units: Vec<u16> = (0..units)
        .map(|i| u16_at(bytes, data_at + i * 2))
        .collect::<Option<Vec<u16>>>()?;
    Some(String::from_utf16_lossy(&units))
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let slice = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

// ---------------------------------------------------------------------------
// Adding one resource (used for a network security config an app lacks).

struct ArscChunk {
    at: usize,
    header: usize,
    size: usize,
    kind: u16,
}

fn walk_arsc_chunks(bytes: &[u8], start: usize, end: usize) -> Result<Vec<ArscChunk>, String> {
    let mut out = Vec::new();
    let mut pos = start;
    while pos < end {
        if pos + 8 > end {
            return Err("resources.arsc has a partial chunk header".to_string());
        }
        let kind = u16_at(bytes, pos).unwrap_or(0);
        let header = u16_at(bytes, pos + 2).unwrap_or(0) as usize;
        let size = u32_at(bytes, pos + 4).unwrap_or(0) as usize;
        if header < 8
            || !header.is_multiple_of(4)
            || size < header
            || !size.is_multiple_of(4)
            || pos.checked_add(size).is_none_or(|e| e > end)
        {
            return Err(format!(
                "resources.arsc chunk 0x{kind:04x} at {pos} is malformed"
            ));
        }
        out.push(ArscChunk {
            at: pos,
            header,
            size,
            kind,
        });
        pos += size;
    }
    Ok(out)
}

fn pool_for_append(
    bytes: &[u8],
    at: usize,
    end: usize,
    label: &str,
) -> Result<(Vec<String>, bool), String> {
    if u16_at(bytes, at) != Some(RES_STRING_POOL)
        || u16_at(bytes, at + 2) != Some(28)
        || u32_at(bytes, at + 12) != Some(0)
        || at + 28 > end
    {
        return Err(format!("the {label} string pool has an unsupported header"));
    }
    let size = u32_at(bytes, at + 4).unwrap_or(0) as usize;
    if size < 28 || at + size > end {
        return Err(format!("the {label} string pool runs past its container"));
    }
    let strings = string_pool(bytes, at, at + size)
        .ok_or_else(|| format!("the {label} string pool could not be read"))?;
    let utf8 = u32_at(bytes, at + 16).unwrap_or(0) & (1 << 8) != 0;
    Ok((strings, utf8))
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Add `xml/<entry_name>` mapped to the zip path `zip_path` in `arsc`, leaving
/// every existing resource's id, name and value untouched. Returns the new
/// table bytes and the new resource id.
///
/// A network security config added to an app that had none points at a new
/// resource, so no existing `xml` file (FileProvider paths, backup rules, ...)
/// is ever overwritten. `package_name` is written into the package header only
/// when the table has no package chunk yet (`packageCount == 0`).
pub fn add_xml_resource(
    arsc: &[u8],
    entry_name: &str,
    zip_path: &str,
    package_name: &str,
) -> Result<(Vec<u8>, u32), String> {
    if entry_name.is_empty()
        || !entry_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err("resource entry name must be ASCII letters, digits or underscores".to_string());
    }
    if u16_at(arsc, 0) != Some(RES_TABLE) {
        return Err("not a resource table".to_string());
    }
    let table_header = u16_at(arsc, 2).unwrap_or(0) as usize;
    let table_size = u32_at(arsc, 4).unwrap_or(0) as usize;
    if table_header < 12
        || !table_header.is_multiple_of(4)
        || table_header > table_size
        || table_size > arsc.len()
    {
        return Err("resource table header size is out of range".to_string());
    }
    let top_chunks = walk_arsc_chunks(arsc, table_header, table_size)?;

    // Global value string pool (holds file paths); created if missing.
    let global = top_chunks.iter().find(|c| c.kind == RES_STRING_POOL);
    let (mut global_strings, global_utf8) = match global {
        Some(g) => pool_for_append(arsc, g.at, g.at + g.size, "global")?,
        None => (Vec::new(), true),
    };
    let global_str_idx = match global_strings.iter().position(|s| s == zip_path) {
        Some(i) => i as u32,
        None => {
            global_strings.push(zip_path.to_string());
            (global_strings.len() - 1) as u32
        }
    };
    let new_global_chunk = crate::axml::encode_string_pool(&global_strings, global_utf8)?;

    // Donor default ResTable_config for a brand-new default type chunk.
    let donor_config: Vec<u8> = top_chunks
        .iter()
        .filter(|c| c.kind == RES_TABLE_PACKAGE)
        .flat_map(|p| {
            let inner = walk_arsc_chunks(arsc, p.at + p.header, p.at + p.size).unwrap_or_default();
            inner
                .into_iter()
                .filter_map(|c| {
                    if c.kind == RES_TABLE_TYPE && is_default_type_chunk(arsc, &c) && c.header >= 24
                    {
                        Some(arsc[c.at + 20..c.at + c.header].to_vec())
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
        })
        .next()
        .unwrap_or_default();

    // Pick the app's own package: 0x7f first, else the first non-framework one.
    let packages: Vec<&ArscChunk> = top_chunks
        .iter()
        .filter(|c| c.kind == RES_TABLE_PACKAGE)
        .collect();
    let pkg = packages
        .iter()
        .copied()
        .find(|c| u32_at(arsc, c.at + 8) == Some(0x7f))
        .or_else(|| {
            packages
                .iter()
                .copied()
                .find(|c| matches!(u32_at(arsc, c.at + 8), Some(id) if (2..=0xff).contains(&id)))
        });

    let (new_pkg_bytes, res_id, replacing_pkg) = match pkg {
        Some(pkg) => {
            let bytes = extend_package(arsc, pkg, entry_name, global_str_idx, &donor_config)?;
            let (bytes, id) = bytes;
            (bytes, id, Some(pkg.at))
        }
        None => {
            let used_ids: Vec<u32> = packages
                .iter()
                .filter_map(|p| u32_at(arsc, p.at + 8))
                .collect();
            let new_id = if !used_ids.contains(&0x7f) {
                0x7fu32
            } else {
                (2u32..0x7f)
                    .find(|id| !used_ids.contains(id))
                    .ok_or("no free package id")?
            };
            let (bytes, id) = create_package(
                new_id,
                package_name,
                entry_name,
                global_str_idx,
                &donor_config,
            )?;
            (bytes, id, None)
        }
    };

    let mut body = Vec::new();
    if global.is_none() {
        body.extend_from_slice(&new_global_chunk);
    }
    for c in &top_chunks {
        if c.kind == RES_STRING_POOL && Some(c.at) == global.map(|g| g.at) {
            body.extend_from_slice(&new_global_chunk);
        } else if Some(c.at) == replacing_pkg {
            body.extend_from_slice(&new_pkg_bytes);
        } else {
            body.extend_from_slice(&arsc[c.at..c.at + c.size]);
        }
    }
    if replacing_pkg.is_none() {
        body.extend_from_slice(&new_pkg_bytes);
    }

    let mut out_header = arsc[..table_header].to_vec();
    let new_table_size = table_header + body.len();
    if new_table_size > u32::MAX as usize {
        return Err("resource table would exceed 4 GB".to_string());
    }
    out_header[4..8].copy_from_slice(&(new_table_size as u32).to_le_bytes());
    let pkg_count = u32_at(arsc, 8).unwrap_or(0);
    let new_pkg_count = if replacing_pkg.is_none() {
        pkg_count
            .checked_add(1)
            .ok_or("the resource table package count is at its maximum")?
    } else {
        pkg_count
    };
    out_header[8..12].copy_from_slice(&new_pkg_count.to_le_bytes());
    let mut out = out_header;
    out.extend_from_slice(&body);

    // Prove the new table resolves the new entry and kept every old one.
    let old_table = parse(arsc)?;
    let new_table = parse(&out)?;
    if new_table.text(res_id).as_deref() != Some(zip_path) {
        return Err("the added resource did not resolve to its file in the new table".to_string());
    }
    if new_table.id_of("xml", entry_name) != Some(res_id) {
        return Err("the added resource name did not map to its id in the new table".to_string());
    }
    for (id, name) in &old_table.names {
        if new_table.names.get(id) != Some(name)
            || new_table.entries.get(id) != old_table.entries.get(id)
        {
            return Err(format!(
                "existing resource 0x{id:08x} changed while adding xml/{entry_name}"
            ));
        }
    }
    for id in old_table.entries.keys() {
        if new_table.entries.get(id) != old_table.entries.get(id) {
            return Err(format!("existing resource value 0x{id:08x} changed"));
        }
    }
    verify_type_chunk_layouts(&out)?;
    Ok((out, res_id))
}

/// Check every `ResTable_type` chunk in `arsc` against AOSP's `ResTable::add`
/// preconditions (`entryCount` and `entriesStart` inside the chunk, offset
/// table fitting before `entriesStart`).
fn verify_type_chunk_layouts(arsc: &[u8]) -> Result<(), String> {
    let table_header = u16_at(arsc, 2).unwrap_or(0) as usize;
    let table_size = u32_at(arsc, 4).unwrap_or(0) as usize;
    for top in walk_arsc_chunks(arsc, table_header, table_size)? {
        if top.kind != RES_TABLE_PACKAGE {
            continue;
        }
        for c in walk_arsc_chunks(arsc, top.at + top.header, top.at + top.size)? {
            if c.kind != RES_TABLE_TYPE {
                continue;
            }
            let entry_count = u32_at(arsc, c.at + 12).unwrap_or(0) as usize;
            let entries_start = u32_at(arsc, c.at + 16).unwrap_or(0) as usize;
            let flags = arsc.get(c.at + 9).copied().unwrap_or(0);
            let unit = if flags & FLAG_SPARSE != 0 || flags & FLAG_OFFSET16 != 0 {
                if flags & FLAG_SPARSE != 0 {
                    4
                } else {
                    2
                }
            } else {
                4
            };
            let table_ok = entry_count
                .checked_mul(unit)
                .and_then(|n| c.header.checked_add(n))
                .is_some_and(|end| end <= entries_start);
            let data_ok = entry_count == 0
                || entries_start
                    .checked_add(8)
                    .is_some_and(|min_size| min_size <= c.size);
            if c.header < 20 || entries_start < c.header || !table_ok || !data_ok {
                return Err("rebuilt resource table has an invalid type chunk layout".to_string());
            }
        }
    }
    Ok(())
}

fn extend_package(
    arsc: &[u8],
    pkg: &ArscChunk,
    entry_name: &str,
    global_str_idx: u32,
    donor_config: &[u8],
) -> Result<(Vec<u8>, u32), String> {
    let pkg_id = u32_at(arsc, pkg.at + 8).unwrap_or(0);
    if pkg_id == 0
        || pkg_id > 0xff
        || pkg.header < 284
        || !pkg.header.is_multiple_of(4)
        || pkg.header > pkg.size
    {
        return Err("the application package header is not supported".to_string());
    }
    if pkg.header >= 288 && u32_at(arsc, pkg.at + 284).unwrap_or(0) != 0 {
        return Err("packages with typeIdOffset cannot be extended".to_string());
    }
    let type_strings_rel = u32_at(arsc, pkg.at + 268).unwrap_or(0) as usize;
    let key_strings_rel = u32_at(arsc, pkg.at + 276).unwrap_or(0) as usize;
    if type_strings_rel == 0 || key_strings_rel == 0 {
        return Err("package inherits type or key pools and cannot be extended".to_string());
    }
    let inner = walk_arsc_chunks(arsc, pkg.at + pkg.header, pkg.at + pkg.size)?;
    for c in &inner {
        if c.at - pkg.at < pkg.header {
            return Err("package child chunk overlaps its header".to_string());
        }
    }

    let type_pool_chunk = inner
        .iter()
        .find(|c| (c.at - pkg.at) == type_strings_rel)
        .ok_or("package typeStrings offset does not point at a chunk")?;
    let key_pool_chunk = inner
        .iter()
        .find(|c| (c.at - pkg.at) == key_strings_rel)
        .ok_or("package keyStrings offset does not point at a chunk")?;
    let (mut type_names, type_utf8) = pool_for_append(
        arsc,
        type_pool_chunk.at,
        type_pool_chunk.at + type_pool_chunk.size,
        "type",
    )?;
    let (mut key_names, key_utf8) = pool_for_append(
        arsc,
        key_pool_chunk.at,
        key_pool_chunk.at + key_pool_chunk.size,
        "key",
    )?;
    if key_names.iter().any(|s| s == entry_name) {
        return Err(format!("'{entry_name}' is already in the key string pool"));
    }
    let new_key_idx = key_names.len() as u32;
    key_names.push(entry_name.to_string());
    let new_key_pool = crate::axml::encode_string_pool(&key_names, key_utf8)?;

    let max_spec_id = inner
        .iter()
        .filter(|c| c.kind == RES_TABLE_TYPE_SPEC)
        .map(|c| arsc.get(c.at + 8).copied().unwrap_or(0) as usize)
        .max()
        .unwrap_or(0);
    let existing_xml = type_names.iter().position(|s| s == "xml");
    let mut created_type_pool: Option<Vec<u8>> = None;
    let xml_type_id: u8 = match existing_xml {
        Some(index) => {
            u8::try_from(index + 1).map_err(|_| "too many resource types".to_string())?
        }
        None => {
            if type_names.len() >= 255 || max_spec_id > type_names.len() {
                return Err("cannot add an xml resource type to this package".to_string());
            }
            let id = (type_names.len() + 1) as u8;
            type_names.push("xml".to_string());
            created_type_pool = Some(crate::axml::encode_string_pool(&type_names, type_utf8)?);
            id
        }
    };

    let matching_specs: Vec<&ArscChunk> = inner
        .iter()
        .filter(|c| {
            c.kind == RES_TABLE_TYPE_SPEC
                && c.header >= 16
                && arsc.get(c.at + 8).copied().unwrap_or(0) == xml_type_id
        })
        .collect();
    if matching_specs.len() > 1 {
        return Err("package has duplicate typeSpec chunks for xml".to_string());
    }
    let (new_entry_idx, new_spec_count) = match matching_specs.first() {
        Some(spec) => {
            let old_count = u32_at(arsc, spec.at + 12).unwrap_or(0);
            let table_end = (old_count as usize)
                .checked_mul(4)
                .and_then(|n| spec.header.checked_add(n));
            if old_count >= 0xffff || table_end.is_none_or(|end| end > spec.size) {
                return Err("xml typeSpec count is out of range".to_string());
            }
            (old_count, old_count + 1)
        }
        None => (0u32, 1u32),
    };

    let type_chunks: Vec<usize> = inner
        .iter()
        .enumerate()
        .filter(|(_, c)| {
            c.kind == RES_TABLE_TYPE
                && c.header >= 20
                && arsc.get(c.at + 8).copied().unwrap_or(0) == xml_type_id
        })
        .map(|(i, _)| i)
        .collect();
    if matching_specs.is_empty() && !type_chunks.is_empty() {
        return Err("package has xml type chunks without a typeSpec".to_string());
    }

    let mut replacements: std::collections::HashMap<usize, Vec<u8>> =
        std::collections::HashMap::new();
    if let Some(new_tp) = created_type_pool {
        replacements.insert(type_strings_rel, new_tp);
    }
    replacements.insert(key_strings_rel, new_key_pool);

    let mut appended: Vec<Vec<u8>> = Vec::new();
    if let Some(spec) = matching_specs.first() {
        replacements.insert(
            spec.at - pkg.at,
            rebuild_typespec_chunk(arsc, spec.at, spec.size, new_spec_count)?,
        );
    } else {
        // typeSpec precedes the new type chunk in `appended`.
        appended.push(make_typespec_chunk(xml_type_id, 1));
    }

    let default_pos = type_chunks
        .iter()
        .copied()
        .find(|&i| is_default_type_chunk(arsc, &inner[i]));
    match default_pos {
        Some(real_target) => {
            for &i in &type_chunks {
                let c = &inner[i];
                let rel = c.at - pkg.at;
                let mode = if i == real_target {
                    TypeEdit::AddEntry {
                        slot: new_entry_idx as usize,
                    }
                } else {
                    TypeEdit::PadNoEntry {
                        total_slots: new_spec_count as usize,
                    }
                };
                replacements.insert(
                    rel,
                    rebuild_type_chunk(arsc, c.at, c.size, mode, new_key_idx, global_str_idx)?,
                );
            }
        }
        None => {
            // The package has no default-config `xml` type chunk (for example
            // only res/xml-fr/...). Put the new resource in a fresh default
            // chunk rather than a locale-specific one, which other locales
            // would fail to match at runtime.
            for &i in &type_chunks {
                let c = &inner[i];
                let mode = TypeEdit::PadNoEntry {
                    total_slots: new_spec_count as usize,
                };
                replacements.insert(
                    c.at - pkg.at,
                    rebuild_type_chunk(arsc, c.at, c.size, mode, new_key_idx, global_str_idx)?,
                );
            }
            let template = make_default_type_chunk(donor_config, xml_type_id);
            let fresh = rebuild_type_chunk(
                &template,
                0,
                template.len(),
                TypeEdit::AddEntry {
                    slot: new_entry_idx as usize,
                },
                new_key_idx,
                global_str_idx,
            )?;
            appended.push(fresh);
        }
    }

    let mut inner_out: Vec<u8> = Vec::new();
    let mut new_type_strings_rel = type_strings_rel as u32;
    let mut new_key_strings_rel = key_strings_rel as u32;
    for c in &inner {
        let rel = c.at - pkg.at;
        if rel == type_strings_rel {
            new_type_strings_rel = (pkg.header + inner_out.len()) as u32;
        }
        if rel == key_strings_rel {
            new_key_strings_rel = (pkg.header + inner_out.len()) as u32;
        }
        if let Some(new_bytes) = replacements.get(&rel) {
            inner_out.extend_from_slice(new_bytes);
        } else {
            inner_out.extend_from_slice(&arsc[c.at..c.at + c.size]);
        }
    }
    for chunk in &appended {
        inner_out.extend_from_slice(chunk);
    }

    let new_pkg_size = pkg.header + inner_out.len();
    if new_pkg_size > u32::MAX as usize {
        return Err("package would exceed 4 GB".to_string());
    }
    let mut new_pkg = Vec::with_capacity(new_pkg_size);
    new_pkg.extend_from_slice(&arsc[pkg.at..pkg.at + pkg.header]);
    new_pkg[4..8].copy_from_slice(&(new_pkg_size as u32).to_le_bytes());
    new_pkg[268..272].copy_from_slice(&new_type_strings_rel.to_le_bytes());
    new_pkg[276..280].copy_from_slice(&new_key_strings_rel.to_le_bytes());
    new_pkg.extend_from_slice(&inner_out);
    let res_id: u32 = (pkg_id << 24) | ((xml_type_id as u32) << 16) | new_entry_idx;
    Ok((new_pkg, res_id))
}

fn create_package(
    pkg_id: u32,
    package_name: &str,
    entry_name: &str,
    global_str_idx: u32,
    donor_config: &[u8],
) -> Result<(Vec<u8>, u32), String> {
    let type_names = vec!["xml".to_string()];
    let key_names = vec![entry_name.to_string()];
    let type_pool = crate::axml::encode_string_pool(&type_names, true)?;
    let key_pool = crate::axml::encode_string_pool(&key_names, true)?;
    let type_strings_rel = 288usize;
    let key_strings_rel = type_strings_rel + type_pool.len();
    let type_spec = make_typespec_chunk(1, 1);
    let template = make_default_type_chunk(donor_config, 1);
    let type_chunk = rebuild_type_chunk(
        &template,
        0,
        template.len(),
        TypeEdit::AddEntry { slot: 0 },
        0,
        global_str_idx,
    )?;
    let pkg_size = key_strings_rel + key_pool.len() + type_spec.len() + type_chunk.len();

    let mut pkg = vec![0u8; 288];
    pkg[0..2].copy_from_slice(&RES_TABLE_PACKAGE.to_le_bytes());
    pkg[2..4].copy_from_slice(&288u16.to_le_bytes());
    pkg[4..8].copy_from_slice(&(pkg_size as u32).to_le_bytes());
    pkg[8..12].copy_from_slice(&pkg_id.to_le_bytes());
    let units: Vec<u16> = package_name.encode_utf16().take(127).collect();
    for (i, u) in units.iter().enumerate() {
        pkg[12 + i * 2..14 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    pkg[268..272].copy_from_slice(&(type_strings_rel as u32).to_le_bytes());
    pkg[276..280].copy_from_slice(&(key_strings_rel as u32).to_le_bytes());
    pkg.extend_from_slice(&type_pool);
    pkg.extend_from_slice(&key_pool);
    pkg.extend_from_slice(&type_spec);
    pkg.extend_from_slice(&type_chunk);
    Ok((pkg, (pkg_id << 24) | (1 << 16)))
}

#[derive(Clone, Copy)]
enum TypeEdit {
    AddEntry { slot: usize },
    PadNoEntry { total_slots: usize },
}

fn is_default_type_chunk(bytes: &[u8], c: &ArscChunk) -> bool {
    if c.header <= 24 || c.at + c.header > bytes.len() {
        return false;
    }
    bytes[c.at + 24..c.at + c.header].iter().all(|b| *b == 0)
}

fn make_typespec_chunk(type_id: u8, entry_count: u32) -> Vec<u8> {
    let size = 16 + (entry_count as usize) * 4;
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&RES_TABLE_TYPE_SPEC.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(&(size as u32).to_le_bytes());
    out.push(type_id);
    out.push(0);
    out.extend_from_slice(&0u16.to_le_bytes()); // typesCount
    out.extend_from_slice(&entry_count.to_le_bytes());
    for _ in 0..entry_count {
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    out
}

fn rebuild_typespec_chunk(
    bytes: &[u8],
    at: usize,
    size: usize,
    new_count: u32,
) -> Result<Vec<u8>, String> {
    let header = u16_at(bytes, at + 2).unwrap_or(0) as usize;
    let old_count = u32_at(bytes, at + 12).unwrap_or(0) as usize;
    let old_end = old_count
        .checked_mul(4)
        .and_then(|n| header.checked_add(n))
        .ok_or("typeSpec size overflow")?;
    let new_size = (new_count as usize)
        .checked_mul(4)
        .and_then(|n| header.checked_add(n))
        .ok_or("typeSpec size overflow")?;
    if header < 16 || old_end > size {
        return Err("typeSpec chunk header is out of range".to_string());
    }
    let mut out = Vec::with_capacity(new_size);
    out.extend_from_slice(&bytes[at..at + header]);
    out[4..8].copy_from_slice(&(new_size as u32).to_le_bytes());
    out[12..16].copy_from_slice(&new_count.to_le_bytes());
    out.extend_from_slice(&bytes[at + header..at + old_end]);
    for _ in old_count..new_count as usize {
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    Ok(out)
}

/// An empty default-config `ResTable_type` template (`entryCount = 0`) to pass
/// through [`rebuild_type_chunk`] `AddEntry`, so its offset table and entry
/// area are built by the one writer.
fn make_default_type_chunk(config_src: &[u8], type_id: u8) -> Vec<u8> {
    let config_len = if config_src.is_empty() {
        64
    } else {
        config_src.len()
    };
    let header_aligned = align4(20 + config_len);
    let mut out = vec![0u8; header_aligned];
    out[0..2].copy_from_slice(&RES_TABLE_TYPE.to_le_bytes());
    out[2..4].copy_from_slice(&(header_aligned as u16).to_le_bytes());
    out[4..8].copy_from_slice(&(header_aligned as u32).to_le_bytes());
    out[8] = type_id;
    out[9] = 0; // flags: plain 32-bit offsets
    out[12..16].copy_from_slice(&0u32.to_le_bytes()); // entryCount = 0
    out[16..20].copy_from_slice(&(header_aligned as u32).to_le_bytes());
    if !config_src.is_empty() {
        out[20..20 + config_src.len()].copy_from_slice(config_src);
    }
    out[20..24].copy_from_slice(&(config_len as u32).to_le_bytes());
    out
}

fn write_simple_string_entry(dst: &mut [u8], key_idx: u32, global_idx: u32) {
    // ResTable_entry (8 bytes) + Res_value (8 bytes).
    dst[0..2].copy_from_slice(&8u16.to_le_bytes());
    dst[2..4].copy_from_slice(&0u16.to_le_bytes()); // flags: plain value entry
    dst[4..8].copy_from_slice(&key_idx.to_le_bytes());
    dst[8..10].copy_from_slice(&8u16.to_le_bytes()); // Res_value.size
    dst[10] = 0; // res0
    dst[11] = TYPE_STRING; // dataType = TYPE_STRING
    dst[12..16].copy_from_slice(&global_idx.to_le_bytes());
}

fn rebuild_type_chunk(
    bytes: &[u8],
    at: usize,
    size: usize,
    mode: TypeEdit,
    key_idx: u32,
    global_idx: u32,
) -> Result<Vec<u8>, String> {
    let header = u16_at(bytes, at + 2).unwrap_or(0) as usize;
    let entry_count = u32_at(bytes, at + 12).unwrap_or(0) as usize;
    let entries_start = u32_at(bytes, at + 16).unwrap_or(0) as usize;
    if header < 20
        || !header.is_multiple_of(4)
        || entries_start < header
        || entries_start > size
        || at.checked_add(size).is_none_or(|end| end > bytes.len())
    {
        return Err("type chunk header offsets are out of range".to_string());
    }
    let type_flags = bytes.get(at + 9).copied().unwrap_or(0);
    let table_start = at + header;
    let entries_base = at + entries_start;
    let old_data = &bytes[entries_base..at + size];
    // At least 8 bytes after entriesStart: AOSP rejects any type chunk with
    // entryCount != 0 and entriesStart > size - sizeof(ResTable_entry).
    let new_off_rel = align4(old_data.len()).max(8);
    let fits_div4 = (new_off_rel / 4) < 0xFFFF;

    if type_flags & FLAG_SPARSE != 0 {
        if entry_count > (entries_start - header) / 4 {
            return Err("sparse type chunk offset table runs past entriesStart".to_string());
        }
        if let TypeEdit::PadNoEntry { .. } = mode {
            // Sparse `entryCount` is the pair count; other configs stay as they are.
            return Ok(bytes[at..at + size].to_vec());
        }
        let slot = match mode {
            TypeEdit::AddEntry { slot } => slot,
            TypeEdit::PadNoEntry { .. } => return Ok(bytes[at..at + size].to_vec()),
        };
        let mut pairs: Vec<(u32, u32)> = Vec::with_capacity(entry_count + 1);
        for i in 0..entry_count {
            let p = table_start + i * 4;
            let idx = u16_at(bytes, p).unwrap_or(0) as u32;
            let off = u16_at(bytes, p + 2).unwrap_or(0) as u32 * 4;
            if idx as usize != slot {
                pairs.push((idx, off));
            }
        }
        if slot <= 0xfffe && fits_div4 {
            pairs.push((slot as u32, new_off_rel as u32));
            pairs.sort_by_key(|(idx, _)| *idx);
            let pair_table_len = pairs.len() * 4;
            let new_entries_start = align4(header + pair_table_len);
            let entry_area_len = new_off_rel + 16;
            let chunk_size = new_entries_start + entry_area_len;
            let mut out = Vec::with_capacity(chunk_size);
            out.extend_from_slice(&bytes[at..at + header]);
            for (idx, off) in &pairs {
                out.extend_from_slice(&(*idx as u16).to_le_bytes());
                out.extend_from_slice(&((*off / 4) as u16).to_le_bytes());
            }
            out.resize(new_entries_start, 0);
            out.extend_from_slice(old_data);
            out.resize(new_entries_start + new_off_rel, 0);
            let start = out.len();
            out.extend_from_slice(&[0u8; 16]);
            write_simple_string_entry(&mut out[start..start + 16], key_idx, global_idx);
            out[4..8].copy_from_slice(&(chunk_size as u32).to_le_bytes());
            out[9] = type_flags & !FLAG_OFFSET16;
            out[12..16].copy_from_slice(&(pairs.len() as u32).to_le_bytes());
            out[16..20].copy_from_slice(&(new_entries_start as u32).to_le_bytes());
            return Ok(out);
        }
        // Sparse table offsets would overflow 16 bits: write a plain 32-bit table.
        let total_slots = slot + 1;
        let mut offsets: Vec<u32> = vec![u32::MAX; total_slots];
        for (idx, off) in pairs {
            if (idx as usize) < total_slots {
                offsets[idx as usize] = off;
            }
        }
        offsets[slot] = new_off_rel as u32;
        return write_plain_type_chunk(
            bytes,
            at,
            header,
            type_flags & !(FLAG_SPARSE | FLAG_OFFSET16),
            old_data,
            &offsets,
            true,
            new_off_rel,
            key_idx,
            global_idx,
        );
    }

    // Plain or FLAG_OFFSET16 chunk.
    let entry_size = if type_flags & FLAG_OFFSET16 != 0 {
        2
    } else {
        4
    };
    if entry_count > (entries_start - header) / entry_size {
        return Err("type chunk offset table runs past entriesStart".to_string());
    }
    let mut old_offsets: Vec<u32> = Vec::with_capacity(entry_count);
    for i in 0..entry_count {
        if entry_size == 2 {
            let v = u16_at(bytes, table_start + i * 2).unwrap_or(0xFFFF);
            old_offsets.push(if v == 0xFFFF { u32::MAX } else { v as u32 * 4 });
        } else {
            old_offsets.push(u32_at(bytes, table_start + i * 4).unwrap_or(u32::MAX));
        }
    }
    let (total_slots, new_slot_value) = match mode {
        TypeEdit::AddEntry { slot } => (slot + 1, Some((slot, new_off_rel as u32))),
        TypeEdit::PadNoEntry { total_slots } => (total_slots.max(entry_count), None),
    };
    let mut offsets: Vec<u32> = Vec::with_capacity(total_slots);
    for i in 0..total_slots {
        let base_val = old_offsets.get(i).copied().unwrap_or(u32::MAX);
        let val = match &new_slot_value {
            Some((s, v)) if *s == i => *v,
            _ => base_val,
        };
        offsets.push(val);
    }
    let all_fit_16 = offsets
        .iter()
        .all(|o| *o == u32::MAX || (*o % 4 == 0 && (*o / 4) < 0xffff));
    let keep_offset16 = type_flags & FLAG_OFFSET16 != 0 && all_fit_16;
    let flags_out = if keep_offset16 {
        type_flags
    } else {
        type_flags & !FLAG_OFFSET16
    };
    let add_entry = matches!(mode, TypeEdit::AddEntry { .. });
    write_plain_type_chunk(
        bytes,
        at,
        header,
        flags_out,
        old_data,
        &offsets,
        add_entry,
        new_off_rel,
        key_idx,
        global_idx,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_plain_type_chunk(
    bytes: &[u8],
    at: usize,
    header: usize,
    flags_out: u8,
    old_data: &[u8],
    offsets: &[u32],
    add_entry: bool,
    new_off_rel: usize,
    key_idx: u32,
    global_idx: u32,
) -> Result<Vec<u8>, String> {
    if new_off_rel < align4(old_data.len()) || new_off_rel < 8 || !new_off_rel.is_multiple_of(4) {
        return Err("new type entry offset is not aligned past existing entries".to_string());
    }
    let unit = if flags_out & FLAG_OFFSET16 != 0 { 2 } else { 4 };
    let table_bytes = offsets
        .len()
        .checked_mul(unit)
        .ok_or("offset table size overflow")?;
    let new_entries_start = align4(
        header
            .checked_add(table_bytes)
            .ok_or("offset table offset overflow")?,
    );
    if header > u16::MAX as usize {
        return Err("type chunk header is too large".to_string());
    }
    // `new_off_rel` is >= 8, so `chunk_size - new_entries_start >= 8` always:
    // entriesStart never sits closer than 8 bytes from the chunk end.
    let entry_area_len = if add_entry {
        new_off_rel
            .checked_add(16)
            .ok_or("entry area size overflow")?
    } else {
        new_off_rel
    };
    let chunk_size = new_entries_start
        .checked_add(entry_area_len)
        .ok_or("type chunk size overflow")?;
    if chunk_size > u32::MAX as usize || new_entries_start > u32::MAX as usize {
        return Err("type chunk would exceed 4 GB".to_string());
    }
    let mut out = Vec::with_capacity(chunk_size);
    out.extend_from_slice(&bytes[at..at + header]);
    for off in offsets {
        if unit == 2 {
            let v = if *off == u32::MAX {
                0xFFFFu16
            } else {
                (*off / 4) as u16
            };
            out.extend_from_slice(&v.to_le_bytes());
        } else {
            out.extend_from_slice(&off.to_le_bytes());
        }
    }
    out.resize(new_entries_start, 0);
    out.extend_from_slice(old_data);
    out.resize(new_entries_start + new_off_rel, 0);
    if add_entry {
        let start = out.len();
        out.extend_from_slice(&[0u8; 16]);
        write_simple_string_entry(&mut out[start..start + 16], key_idx, global_idx);
    }
    out[2..4].copy_from_slice(&(header as u16).to_le_bytes());
    out[4..8].copy_from_slice(&(chunk_size as u32).to_le_bytes());
    out[9] = flags_out;
    out[12..16].copy_from_slice(&(offsets.len() as u32).to_le_bytes());
    out[16..20].copy_from_slice(&(new_entries_start as u32).to_le_bytes());
    Ok(out)
}
