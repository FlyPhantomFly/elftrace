//! Android binary XML (AXML), the compact encoding of AndroidManifest.xml.
//!
//! The file is a chunk tree: a string pool followed by start/end element
//! records. Only what a manifest needs is decoded — element names, attributes
//! and their typed values — and every offset, count and length is checked
//! against the buffer because a hostile package controls all of them.

pub mod edit;

pub const CHUNK_XML: u16 = 0x0003;
const CHUNK_STRING_POOL: u16 = 0x0001;
const START_ELEMENT: u16 = 0x0102;
const END_ELEMENT: u16 = 0x0103;
/// Resource ids of the attribute names, one per string-pool slot.
const RESOURCE_MAP: u16 = 0x0180;
const CHUNK_TABLE: u16 = 0x0002;

/// `android.R.attr` ids of the attributes a manifest review reads.
///
/// Android looks attributes up by these ids and never by their text, so a
/// package can blank the names or give an attribute a misleading one. Values
/// from `android.R.attr`; `compileSdkVersion` is written by aapt2 but not public.
const FRAMEWORK_ATTRIBUTES: &[(u32, &str)] = &[
    (0x0101_0000, "theme"),
    (0x0101_0001, "label"),
    (0x0101_0002, "icon"),
    (0x0101_0003, "name"),
    (0x0101_0006, "permission"),
    (0x0101_0007, "readPermission"),
    (0x0101_0008, "writePermission"),
    (0x0101_0009, "protectionLevel"),
    (0x0101_000b, "sharedUserId"),
    (0x0101_000c, "hasCode"),
    (0x0101_000e, "enabled"),
    (0x0101_000f, "debuggable"),
    (0x0101_0010, "exported"),
    (0x0101_0011, "process"),
    (0x0101_0012, "taskAffinity"),
    (0x0101_0018, "authorities"),
    (0x0101_001b, "grantUriPermissions"),
    (0x0101_001c, "priority"),
    (0x0101_001d, "launchMode"),
    (0x0101_0021, "targetPackage"),
    (0x0101_0024, "value"),
    (0x0101_0025, "resource"),
    (0x0101_0026, "mimeType"),
    (0x0101_0027, "scheme"),
    (0x0101_0028, "host"),
    (0x0101_0029, "port"),
    (0x0101_002a, "path"),
    (0x0101_002b, "pathPrefix"),
    (0x0101_002c, "pathPattern"),
    (0x0101_0202, "targetActivity"),
    (0x0101_020c, "minSdkVersion"),
    (0x0101_021b, "versionCode"),
    (0x0101_021c, "versionName"),
    (0x0101_0261, "sharedUserLabel"),
    (0x0101_0270, "targetSdkVersion"),
    (0x0101_0271, "maxSdkVersion"),
    (0x0101_0272, "testOnly"),
    (0x0101_0280, "allowBackup"),
    (0x0101_028e, "required"),
    (0x0101_03a9, "isolatedProcess"),
    (0x0101_04ea, "extractNativeLibs"),
    (0x0101_04ec, "usesCleartextTraffic"),
    (0x0101_04ee, "autoVerify"),
    (0x0101_0527, "networkSecurityConfig"),
    (0x0101_052c, "roundIcon"),
    (0x0101_0572, "compileSdkVersion"),
    (0x0101_0576, "versionCodeMajor"),
    (0x0101_057a, "appComponentFactory"),
    (0x0101_0591, "isSplitRequired"),
    (0x0101_061e, "pathSuffix"),
    (0x0101_0620, "pathAdvancedPattern"),
];

pub(crate) fn framework_name(id: u32) -> Option<&'static str> {
    FRAMEWORK_ATTRIBUTES
        .binary_search_by_key(&id, |(known, _)| *known)
        .ok()
        .map(|index| FRAMEWORK_ATTRIBUTES[index].1)
}

const NO_INDEX: u32 = u32::MAX;

/// A typed attribute value. `Reference` and `Attribute` keep the raw id
/// because resolving it needs `resources.arsc`, which this module does not read.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Reference(u32),
    Attribute(u32),
    None,
}

impl Value {
    /// The value as display text: strings verbatim, references as `@0x…`.
    pub fn text(&self) -> Option<String> {
        match self {
            Value::Str(s) => Some(s.clone()),
            Value::Int(i) => Some(i.to_string()),
            Value::Float(f) => Some(f.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            Value::Reference(id) => Some(format!("@{id:#010x}")),
            Value::Attribute(id) => Some(format!("?{id:#010x}")),
            Value::None => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            Value::Str(s) if s == "true" => Some(true),
            Value::Str(s) if s == "false" => Some(false),
            Value::Int(i) => Some(*i != 0),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            Value::Str(s) => s.trim().parse().ok(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Attribute {
    /// Namespace URI, e.g. `http://schemas.android.com/apk/res/android`.
    pub namespace: Option<String>,
    /// The framework's name when the resource id is a known one, whatever the
    /// string pool says; otherwise the pool's.
    pub name: String,
    /// `android.R.attr` id (or an app attribute's), when the document maps one.
    pub resource_id: Option<u32>,
    /// Named like a framework attribute but without its id, in a document that
    /// maps ids: Android does not see it, so neither does [`Element::attribute`].
    pub ignored: bool,
    pub value: Value,
}

#[derive(Debug, Clone)]
pub struct Element {
    pub name: String,
    pub attributes: Vec<Attribute>,
    pub children: Vec<Element>,
}

impl Element {
    /// Attribute by local name, ignoring its namespace: `android:name` and a
    /// bare `name` both match `"name"`.
    pub fn attribute(&self, name: &str) -> Option<&Value> {
        self.attributes
            .iter()
            .find(|a| a.name == name && !a.ignored)
            .map(|a| &a.value)
    }

    pub fn text(&self, name: &str) -> Option<String> {
        self.attribute(name).and_then(Value::text)
    }

    pub fn boolean(&self, name: &str) -> Option<bool> {
        self.attribute(name).and_then(Value::as_bool)
    }

    pub fn integer(&self, name: &str) -> Option<i64> {
        self.attribute(name).and_then(Value::as_i64)
    }

    /// Replace every reference `lookup` can resolve, here and in all children.
    pub fn resolve(&mut self, lookup: &dyn Fn(u32) -> Option<Value>) {
        for attribute in &mut self.attributes {
            if let Value::Reference(id) = attribute.value {
                if let Some(value) = lookup(id) {
                    attribute.value = value;
                }
            }
        }
        for child in &mut self.children {
            child.resolve(lookup);
        }
    }

    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> {
        self.children.iter().filter(move |c| c.name == name)
    }
}

/// True when the buffer starts with a binary-XML document chunk. Android does
/// not check the chunk type, so some packages write a wrong one to stop other
/// readers; a document that is otherwise well-formed is accepted too.
pub fn looks_binary(bytes: &[u8]) -> bool {
    let (Some(kind), Some(header)) = (u16_at(bytes, 0), u16_at(bytes, 2)) else {
        return false;
    };
    kind == CHUNK_XML
        || (kind != CHUNK_TABLE
            && header == 8
            && u32_at(bytes, 4).is_some_and(|size| size as usize <= bytes.len())
            && u16_at(bytes, 8) == Some(CHUNK_STRING_POOL))
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let slice = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[derive(Default)]
struct Strings {
    values: Vec<String>,
}

impl Strings {
    fn get(&self, index: u32) -> Option<String> {
        if index == NO_INDEX {
            return None;
        }
        self.values.get(index as usize).cloned()
    }
}

/// Read one length byte, then its optional continuation byte. UTF-8 pools
/// store lengths as a 1–2 byte value; UTF-16 pools store a little-endian
/// count with the high bit as the continuation flag.
fn read_len(bytes: &[u8], at: &mut usize, wide: bool) -> Option<usize> {
    if wide {
        let first = u16_at(bytes, *at)? as usize;
        *at += 2;
        if first & 0x8000 == 0 {
            return Some(first);
        }
        let second = u16_at(bytes, *at)? as usize;
        *at += 2;
        Some(((first & 0x7FFF) << 16) | second)
    } else {
        let first = *bytes.get(*at)? as usize;
        *at += 1;
        if first & 0x80 == 0 {
            return Some(first);
        }
        let second = *bytes.get(*at)? as usize;
        *at += 1;
        Some(((first & 0x7F) << 8) | second)
    }
}

fn decode_utf8(bytes: &[u8], at: usize, end: usize) -> String {
    let mut p = at;
    if read_len(bytes, &mut p, false).is_none() {
        return String::new();
    }
    let Some(len) = read_len(bytes, &mut p, false) else {
        return String::new();
    };
    let Some(stop) = p.checked_add(len) else {
        return String::new();
    };
    if stop > end {
        return String::new();
    }
    String::from_utf8_lossy(&bytes[p..stop]).into_owned()
}

fn decode_utf16(bytes: &[u8], at: usize, end: usize) -> String {
    let mut p = at;
    // A UTF-16 pool stores one length (in code units), not the char-byte pair
    // a UTF-8 pool uses.
    let Some(units) = read_len(bytes, &mut p, true) else {
        return String::new();
    };
    let Some(needed) = units.checked_mul(2) else {
        return String::new();
    };
    let Some(stop) = p.checked_add(needed) else {
        return String::new();
    };
    if stop > end {
        return String::new();
    }
    // Decode code units as UTF-16 so surrogate pairs become one character
    // instead of two replacement characters.
    let units: Vec<u16> = (0..units)
        .filter_map(|i| u16_at(bytes, p + i * 2))
        .collect();
    String::from_utf16_lossy(&units)
}

fn parse_string_pool(bytes: &[u8], at: usize, end: usize) -> Result<Strings, String> {
    let header = u16_at(bytes, at + 2).ok_or("truncated string pool")? as usize;
    let count = u32_at(bytes, at + 8).ok_or("truncated string pool")? as usize;
    let flags = u32_at(bytes, at + 16).ok_or("truncated string pool")?;
    let strings_start = u32_at(bytes, at + 20).ok_or("truncated string pool")? as usize;
    let offsets_at = at.checked_add(header).ok_or("string pool overflow")?;
    let data_at = at
        .checked_add(strings_start)
        .ok_or("string pool overflow")?;
    let end = end.min(bytes.len());
    if offsets_at >= end || data_at > end {
        return Err("string pool points past its chunk".to_string());
    }
    // A hostile count cannot make us allocate more than the offset table holds.
    let count = count.min((end - offsets_at) / 4);
    let utf8 = flags & 0x100 != 0;
    let mut values = Vec::with_capacity(count.min(4096));
    for i in 0..count {
        let Some(offset) = u32_at(bytes, offsets_at + i * 4) else {
            break;
        };
        let at = data_at.saturating_add(offset as usize);
        if at >= end {
            values.push(String::new());
            continue;
        }
        values.push(if utf8 {
            decode_utf8(bytes, at, end)
        } else {
            decode_utf16(bytes, at, end)
        });
    }
    Ok(Strings { values })
}

fn decode_value(ty: u8, data: u32, raw: u32, strings: &Strings) -> Value {
    match ty {
        0x00 => Value::None,
        // `@null`.
        0x01 | 0x07 if data == 0 => Value::None,
        // 0x07 and 0x08 are the dynamic forms shared libraries use.
        0x01 | 0x07 => Value::Reference(data),
        0x02 | 0x08 => Value::Attribute(data),
        0x03 => strings
            .get(data)
            .or_else(|| strings.get(raw))
            .map(Value::Str)
            .unwrap_or(Value::None),
        0x04 => Value::Float(f32::from_bits(data) as f64),
        0x10 | 0x11 => Value::Int(data as i32 as i64),
        0x12 => Value::Bool(data != 0),
        _ => strings
            .get(raw)
            .map(Value::Str)
            .unwrap_or(Value::Int(data as i32 as i64)),
    }
}

fn parse_element(
    bytes: &[u8],
    at: usize,
    end: usize,
    strings: &Strings,
    ids: &[u32],
) -> Result<Element, String> {
    let name_index = u32_at(bytes, at + 20).ok_or("truncated element")?;
    let name = strings
        .get(name_index)
        .ok_or("element name index is out of range")?;
    let attribute_start = u16_at(bytes, at + 24).ok_or("truncated element")? as usize;
    let attribute_size = u16_at(bytes, at + 26).ok_or("truncated element")? as usize;
    let attribute_count = u16_at(bytes, at + 28).ok_or("truncated element")? as usize;
    if attribute_size < 20 {
        return Err("attribute record is smaller than 20 bytes".to_string());
    }
    // The node header plus line and comment is 16 bytes; attributeStart is
    // relative to the start-element extension that follows it.
    let base = at
        .checked_add(16)
        .and_then(|a| a.checked_add(attribute_start))
        .ok_or("element offset overflow")?;
    let mut attributes = Vec::with_capacity(attribute_count.min(64));
    for i in 0..attribute_count.min(1024) {
        let Some(p) = base.checked_add(i * attribute_size) else {
            break;
        };
        if p + 20 > end {
            break;
        }
        let ns = u32_at(bytes, p).unwrap_or(NO_INDEX);
        let attr_name = u32_at(bytes, p + 4).unwrap_or(NO_INDEX);
        let raw = u32_at(bytes, p + 8).unwrap_or(NO_INDEX);
        let Some(ty) = bytes.get(p + 15).copied() else {
            break;
        };
        let data = u32_at(bytes, p + 16).unwrap_or(0);
        let resource_id = ids.get(attr_name as usize).copied().filter(|id| *id != 0);
        let known = resource_id.and_then(framework_name);
        let Some(name) = known.map(str::to_string).or_else(|| strings.get(attr_name)) else {
            continue;
        };
        attributes.push(Attribute {
            namespace: strings.get(ns),
            ignored: !ids.is_empty()
                && known.is_none()
                && FRAMEWORK_ATTRIBUTES.iter().any(|(_, known)| *known == name),
            resource_id,
            name,
            value: decode_value(ty, data, raw, strings),
        });
    }
    Ok(Element {
        name,
        attributes,
        children: Vec::new(),
    })
}

/// Parse a binary XML document and return its root element.
pub fn parse(bytes: &[u8]) -> Result<Element, String> {
    if !looks_binary(bytes) {
        return Err("not a binary XML document".to_string());
    }
    let header = u16_at(bytes, 2).unwrap_or(8) as usize;
    let declared = u32_at(bytes, 4).unwrap_or(0) as usize;
    let end = if declared == 0 {
        bytes.len()
    } else {
        declared.min(bytes.len())
    };
    let mut strings = Strings::default();
    let mut ids: Vec<u32> = Vec::new();
    let mut stack: Vec<Element> = Vec::new();
    let mut root: Option<Element> = None;
    let mut offset = header.max(8);
    while offset + 8 <= end {
        let Some(chunk_type) = u16_at(bytes, offset) else {
            break;
        };
        let Some(size) = u32_at(bytes, offset + 4) else {
            break;
        };
        let size = size as usize;
        if size < 8 || size > end - offset {
            break;
        }
        match chunk_type {
            CHUNK_STRING_POOL => {
                strings = parse_string_pool(bytes, offset, offset + size)?;
            }
            RESOURCE_MAP => {
                let header = u16_at(bytes, offset + 2).unwrap_or(8).max(8) as usize;
                ids = bytes[offset..offset + size]
                    .get(header..)
                    .unwrap_or_default()
                    .chunks_exact(4)
                    .map(|raw| u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
                    .collect();
            }
            START_ELEMENT => {
                let element = parse_element(bytes, offset, offset + size, &strings, &ids)?;
                if stack.len() >= 256 {
                    return Err("binary XML nests deeper than 256 elements".to_string());
                }
                stack.push(element);
            }
            END_ELEMENT => {
                if let Some(done) = stack.pop() {
                    match stack.last_mut() {
                        Some(parent) => parent.children.push(done),
                        None => {
                            if root.is_none() {
                                root = Some(done);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        offset += size;
    }
    // A document cut short leaves elements open: close them, so the caller
    // still gets the outermost one with everything read so far.
    while let Some(done) = stack.pop() {
        match stack.last_mut() {
            Some(parent) => parent.children.push(done),
            None => {
                root.get_or_insert(done);
            }
        }
    }
    root.ok_or_else(|| "binary XML has no elements".to_string())
}

/// Write a `ResStringPool` chunk holding [strings] (UTF-8 when `utf8`, else
/// UTF-16), padded to a four-byte boundary. `SORTED_FLAG` is left clear so
/// `indexOfString` scans linearly and a pool in any order still finds its
/// strings. Strings longer than 15-bit lengths (`0x7fff`) are refused rather
/// than written with lengths `read_len` could not read back.
pub(crate) fn encode_string_pool(strings: &[String], utf8: bool) -> Result<Vec<u8>, String> {
    fn len8(len: usize, out: &mut Vec<u8>) {
        if len < 0x80 {
            out.push(len as u8);
        } else {
            out.push(0x80 | ((len >> 8) as u8));
            out.push((len & 0xff) as u8);
        }
    }
    for value in strings {
        let units = value.encode_utf16().count();
        if units > 0x7fff || (utf8 && value.len() > 0x7fff) {
            return Err(format!(
                "string is too long for a string pool ({} UTF-16 units)",
                units
            ));
        }
    }

    let count = strings.len();
    let header = 28usize;
    let strings_start = header + count * 4;
    let mut data = Vec::new();
    let mut offsets = Vec::with_capacity(count);
    for value in strings {
        offsets.push(data.len() as u32);
        if utf8 {
            let bytes = value.as_bytes();
            let units = value.encode_utf16().count();
            len8(units, &mut data);
            len8(bytes.len(), &mut data);
            data.extend_from_slice(bytes);
            data.push(0);
        } else {
            let units: Vec<u16> = value.encode_utf16().collect();
            pool_len16(units.len(), &mut data);
            for unit in &units {
                out_u16(*unit, &mut data);
            }
            out_u16(0, &mut data);
        }
    }
    while !(strings_start + data.len()).is_multiple_of(4) {
        data.push(0);
    }
    let size = strings_start + data.len();
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&CHUNK_STRING_POOL.to_le_bytes());
    out.extend_from_slice(&(header as u16).to_le_bytes());
    out.extend_from_slice(&(size as u32).to_le_bytes());
    out.extend_from_slice(&(count as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // styleCount
    out.extend_from_slice(&(if utf8 { 0x100u32 } else { 0 }).to_le_bytes());
    out.extend_from_slice(&(strings_start as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
    for offset in offsets {
        out.extend_from_slice(&offset.to_le_bytes());
    }
    out.extend_from_slice(&data);
    Ok(out)
}

/// UTF-16 pool length (`decodeLength` on u16: 15 bits, or high bit set + 31 bits
/// in two u16 words).
fn pool_len16(len: usize, out: &mut Vec<u8>) {
    if len < 0x8000 {
        out.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        let hi = 0x8000u16 | ((len >> 16) & 0x7fff) as u16;
        out.extend_from_slice(&hi.to_le_bytes());
        out.extend_from_slice(&((len & 0xffff) as u16).to_le_bytes());
    }
}

fn out_u16(value: u16, out: &mut Vec<u8>) {
    out.extend_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod pool_len_tests {
    use super::pool_len16;

    #[test]
    fn utf16_pool_lengths_encode_all_31_bits() {
        let mut out = Vec::new();
        pool_len16(0x7fff, &mut out);
        assert_eq!(out, vec![0xff, 0x7f]);
        out.clear();
        pool_len16(0x8000, &mut out);
        assert_eq!(out, vec![0x00, 0x80, 0x00, 0x80]);
        out.clear();
        pool_len16(0x12345, &mut out);
        assert_eq!(out, vec![0x01, 0x80, 0x45, 0x23]);
    }
}
