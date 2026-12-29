//! A copy of an APK with some members replaced or added.
//!
//! Every other member keeps its name, its method and its compressed bytes, so
//! nothing the app checks about its own files changes by accident. Stored
//! members are aligned as `zipalign` aligns them (4 bytes, native libraries
//! 16 KiB), because Android maps them straight from the APK. The old signature
//! is left out: it no longer holds, so the result has to be signed again.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{Read, Write};

use super::{central_directory, read_u16, read_u32, zip64_fields};

const STORED: u16 = 0;
const DEFLATED: u16 = 8;
const UTF8: u16 = 0x800;
const LIBRARY_ALIGNMENT: u64 = 16 * 1024;
const ALIGNMENT: u64 = 4;
/// The extra field `apksig` pads a local header with.
const ALIGNMENT_EXTRA: u16 = 0xD935;

/// What [`rewrite`] wrote.
#[derive(Debug, Clone)]
pub struct Rewritten {
    pub bytes: u64,
    /// The signature files of the original, which the copy does not carry.
    pub removed: Vec<String>,
}

/// A JAR signature or a source stamp; the rest of `META-INF` belongs to the app.
pub fn is_signature(name: &str) -> bool {
    if name == "stamp-cert-sha256" {
        return true;
    }
    let upper = name.to_ascii_uppercase();
    let Some(file) = upper.strip_prefix("META-INF/") else {
        return false;
    };
    !file.contains('/')
        && (file == "MANIFEST.MF"
            || file.starts_with("SIG-")
            || [".SF", ".RSA", ".DSA", ".EC"]
                .iter()
                .any(|end| file.ends_with(end)))
}

struct Member<'a> {
    name: &'a [u8],
    flags: u16,
    method: u16,
    /// The DOS time and date, kept as they are.
    stamp: u32,
    crc: u32,
    size: u64,
    /// The bytes as the archive holds them.
    data: &'a [u8],
}

struct Written<'a> {
    name: &'a [u8],
    flags: u16,
    method: u16,
    stamp: u32,
    crc: u32,
    packed: u32,
    size: u32,
    offset: u32,
}

fn damaged() -> String {
    "the APK is damaged".to_string()
}

fn too_large() -> String {
    "the rebuilt APK would need ZIP64 (over 4 GB or 65534 files), which is not supported"
        .to_string()
}

fn members(apk: &[u8]) -> Result<Vec<Member<'_>>, String> {
    let directory =
        central_directory(apk).ok_or("not a zip archive (no end-of-central-directory record)")?;
    let mut out = Vec::with_capacity(directory.count.min(8192));
    let mut cursor = directory.offset;
    for index in 0..directory.count {
        if index % 1024 == 0 {
            crate::request::check()?;
        }
        if read_u32(apk, cursor) != Some(0x0201_4B50) {
            return Err(damaged());
        }
        let field16 = |at: usize| read_u16(apk, cursor + at).ok_or_else(damaged);
        let field32 = |at: usize| read_u32(apk, cursor + at).ok_or_else(damaged);
        let name_len = field16(28)? as usize;
        let extra_len = field16(30)? as usize;
        let comment_len = field16(32)? as usize;
        let name_at = cursor + 46;
        let name = apk.get(name_at..name_at + name_len).ok_or_else(damaged)?;
        let extra = apk
            .get(name_at + name_len..name_at + name_len + extra_len)
            .ok_or_else(damaged)?;
        let mut size = field32(24)? as u64;
        let mut packed = field32(20)? as u64;
        let mut local = field32(42)? as u64;
        zip64_fields(extra, &mut size, &mut packed, &mut local);

        let local = usize::try_from(local).map_err(|_| damaged())?;
        if read_u32(apk, local) != Some(0x0403_4B50) {
            return Err(damaged());
        }
        let local_name = read_u16(apk, local + 26).ok_or_else(damaged)? as usize;
        let local_extra = read_u16(apk, local + 28).ok_or_else(damaged)? as usize;
        let start = local + 30 + local_name + local_extra;
        let data = usize::try_from(packed)
            .ok()
            .and_then(|packed| start.checked_add(packed))
            .and_then(|end| apk.get(start..end))
            .ok_or_else(damaged)?;

        out.push(Member {
            name,
            flags: field16(8)? & UTF8,
            method: field16(10)?,
            stamp: field32(12)?,
            crc: field32(16)?,
            size,
            data,
        });
        cursor = name_at + name_len + extra_len + comment_len;
    }
    Ok(out)
}

/// The padding that puts the data of a stored member on its boundary, as an
/// extra field. `header_end` is where the data would start without it.
fn padding(name: &[u8], method: u16, header_end: u64) -> Vec<u8> {
    if method != STORED {
        return Vec::new();
    }
    let library = name.starts_with(b"lib/") && name.ends_with(b".so");
    let alignment = if library {
        LIBRARY_ALIGNMENT
    } else {
        ALIGNMENT
    };
    let mut pad = (alignment - header_end % alignment) % alignment;
    if pad == 0 {
        return Vec::new();
    }
    // Id, length and the alignment itself take six bytes.
    while pad < 6 {
        pad += alignment;
    }
    let mut extra = Vec::with_capacity(pad as usize);
    extra.extend_from_slice(&ALIGNMENT_EXTRA.to_le_bytes());
    extra.extend_from_slice(&((pad - 4) as u16).to_le_bytes());
    extra.extend_from_slice(&(alignment as u16).to_le_bytes());
    extra.resize(pad as usize, 0);
    extra
}

/// New content by member name. A replaced member has to exist, an added one must not.
#[derive(Debug, Clone, Default)]
pub struct Changes<'a> {
    pub replace: BTreeMap<String, Cow<'a, [u8]>>,
    pub add: BTreeMap<String, Cow<'a, [u8]>>,
}

impl Changes<'_> {
    pub fn is_empty(&self) -> bool {
        self.replace.is_empty() && self.add.is_empty()
    }
}

/// [`rewrite`] with one member replaced.
pub fn replace_member(
    apk: &[u8],
    member: &str,
    bytes: &[u8],
    out: &mut dyn Write,
) -> Result<Rewritten, String> {
    let changes = Changes {
        replace: BTreeMap::from([(member.to_string(), Cow::Borrowed(bytes))]),
        ..Changes::default()
    };
    rewrite(apk, &changes, out)
}

fn deflate(bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut packed = Vec::new();
    flate2::read::DeflateEncoder::new(bytes, flate2::Compression::default())
        .read_to_end(&mut packed)?;
    Ok(packed)
}

/// Write `apk` to `out` with `changes` made and without its signature files.
/// Every member with a replaced name gets the new bytes. Cancellable.
pub fn rewrite(apk: &[u8], changes: &Changes, out: &mut dyn Write) -> Result<Rewritten, String> {
    let mut members = members(apk)?;
    let names: std::collections::HashSet<String> = members
        .iter()
        .map(|m| String::from_utf8_lossy(m.name).into_owned())
        .collect();
    for name in changes.replace.keys() {
        if !names.contains(name) {
            return Err(format!("no entry named '{name}' in the APK"));
        }
    }
    for name in changes.add.keys() {
        if names.contains(name) {
            return Err(format!("the APK already has an entry named '{name}'"));
        }
    }
    if let Some(name) = changes
        .replace
        .keys()
        .chain(changes.add.keys())
        .find(|name| is_signature(name))
    {
        return Err(format!(
            "'{name}' is part of the signature, which the rebuilt copy does not carry"
        ));
    }
    let stamp = members.first().map(|m| m.stamp).unwrap_or(0);
    // The loop below packs their bytes, as it does for a replaced member.
    members.extend(changes.add.keys().map(|name| Member {
        name: name.as_bytes(),
        flags: if name.is_ascii() { 0 } else { UTF8 },
        method: DEFLATED,
        stamp,
        crc: 0,
        size: 0,
        data: &[],
    }));

    let fail = |e: std::io::Error| format!("cannot write the rebuilt APK: {e}");
    let mut position: u64 = 0;
    let mut written: Vec<Written> = Vec::with_capacity(members.len());
    let mut removed = Vec::new();
    let total = members.len() as u64;
    for (done, old) in members.iter().enumerate() {
        crate::request::check()?;
        if done % 64 == 0 {
            crate::request::progress(done as u64, total, "writing the APK");
        }
        let shown = String::from_utf8_lossy(old.name);
        if is_signature(&shown) {
            removed.push(shown.into_owned());
            continue;
        }
        if old.method != STORED && old.method != DEFLATED {
            return Err(format!(
                "'{shown}' is packed in a way that cannot be copied"
            ));
        }

        let replaced;
        let new = changes
            .replace
            .get(&*shown)
            .or_else(|| changes.add.get(&*shown));
        let (data, crc, size): (&[u8], u32, u64) = if let Some(bytes) = new {
            let mut crc = flate2::Crc::new();
            crc.update(bytes);
            replaced = if old.method == STORED {
                bytes.to_vec()
            } else {
                deflate(bytes).map_err(fail)?
            };
            (&replaced, crc.sum(), bytes.len() as u64)
        } else {
            (old.data, old.crc, old.size)
        };

        let field = |value: u64| {
            u32::try_from(value)
                .ok()
                .filter(|v| *v != u32::MAX)
                .ok_or_else(too_large)
        };
        let entry = Written {
            name: old.name,
            flags: old.flags,
            method: old.method,
            stamp: old.stamp,
            crc,
            packed: field(data.len() as u64)?,
            size: field(size)?,
            offset: field(position)?,
        };
        let extra = padding(old.name, old.method, position + 30 + old.name.len() as u64);
        let mut header = Vec::with_capacity(30 + old.name.len() + extra.len());
        header.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        header.extend_from_slice(&20u16.to_le_bytes());
        describe(&mut header, &entry);
        header.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        header.extend_from_slice(old.name);
        header.extend_from_slice(&extra);
        out.write_all(&header).map_err(fail)?;
        out.write_all(data).map_err(fail)?;
        position += header.len() as u64 + data.len() as u64;
        written.push(entry);
    }

    if written.len() >= u16::MAX as usize {
        return Err(too_large());
    }
    let mut directory = Vec::new();
    for entry in &written {
        directory.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        directory.extend_from_slice(&20u16.to_le_bytes());
        directory.extend_from_slice(&20u16.to_le_bytes());
        describe(&mut directory, entry);
        // Extra field, comment, disk number and attributes: none.
        directory.extend_from_slice(&[0; 12]);
        directory.extend_from_slice(&entry.offset.to_le_bytes());
        directory.extend_from_slice(entry.name);
    }
    let start = u32::try_from(position).map_err(|_| too_large())?;
    let length = u32::try_from(directory.len()).map_err(|_| too_large())?;
    let count = written.len() as u16;
    directory.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    directory.extend_from_slice(&[0; 4]);
    directory.extend_from_slice(&count.to_le_bytes());
    directory.extend_from_slice(&count.to_le_bytes());
    directory.extend_from_slice(&length.to_le_bytes());
    directory.extend_from_slice(&start.to_le_bytes());
    directory.extend_from_slice(&0u16.to_le_bytes());
    out.write_all(&directory).map_err(fail)?;

    Ok(Rewritten {
        bytes: position + directory.len() as u64,
        removed,
    })
}

/// The fields a local header and a directory record share, up to the length
/// of the name.
fn describe(into: &mut Vec<u8>, entry: &Written) {
    into.extend_from_slice(&entry.flags.to_le_bytes());
    into.extend_from_slice(&entry.method.to_le_bytes());
    into.extend_from_slice(&entry.stamp.to_le_bytes());
    into.extend_from_slice(&entry.crc.to_le_bytes());
    into.extend_from_slice(&entry.packed.to_le_bytes());
    into.extend_from_slice(&entry.size.to_le_bytes());
    into.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
}
