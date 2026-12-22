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
