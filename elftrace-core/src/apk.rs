//! Read the entries of an APK (or any zip) without unpacking the whole file.
//!
//! An APK is a zip whose interesting members are the native libraries under
//! `lib/<abi>/` and the `classes*.dex` bytecode. The app already streams the
//! zip on the device; this module is the same door for an MCP client, plus
//! the entry extraction it needs. A bundle of split APKs (`.apks`, `.xapk`,
//! `.apkm`) opens the same way: its members are named `base.apk!/classes.dex`.
//!
//! Only the central directory is trusted, and every offset and size is
//! checked against the buffer, because a hostile package can claim anything.

use std::collections::HashSet;
use std::io::Read;
use std::sync::Arc;

pub use crate::signing::{signing, Signing};

pub mod rewrite;

/// Refuse a single entry bigger than this: an APK that inflates to gigabytes
/// from a few kilobytes is a decompression bomb, not a library.
pub const MAX_ENTRY: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, serde::Serialize)]
pub struct Entry {
    /// Member name; inside a split bundle, `base.apk!/lib/arm64-v8a/libx.so`.
    pub name: String,
    pub size: u64,
    pub compressed_size: u64,
    /// `stored`, `deflate`, or `unknown` for a method Android does not know
    /// (it then reads the entry as stored, and so does [`extract`]).
    pub method: &'static str,
    /// What the entry is for: `native`, `dex`, `hermes` or `other`.
    pub kind: &'static str,
    #[serde(skip)]
    local_offset: usize,
    /// The inflated split this entry lives in. `None` when its bytes are in
    /// the package buffer itself.
    #[serde(skip)]
    container: Option<Arc<Vec<u8>>>,
}

/// One APK inside a split bundle.
#[derive(Debug, Clone)]
pub struct Part {
    pub name: String,
    inflated: Option<Arc<Vec<u8>>>,
    range: std::ops::Range<usize>,
}

impl Part {
    /// The APK's own bytes, given the bundle buffer.
    pub fn bytes<'a>(&'a self, bundle: &'a [u8]) -> &'a [u8] {
        match &self.inflated {
            Some(data) => data,
            None => bundle.get(self.range.clone()).unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Package {
    pub path: String,
    pub entries: Vec<Entry>,
    pub libraries: usize,
    pub dex_files: usize,
    /// ABI folders present, most specific first (`arm64-v8a`, `armeabi-v7a`, ...).
    pub abis: Vec<String>,
    /// Hermes bundles, identified by entry name only; no header is read here.
    pub hermes_files: usize,
    /// Oddities in the zip structure a normal build never has: things that
    /// make tools and Android disagree about the content.
    pub anomalies: Vec<String>,
    /// The APKs of a split bundle (`.apks`, `.xapk`, `.apkm`), base first.
    /// Empty for a plain APK.
    #[serde(skip)]
    pub parts: Vec<Part>,
}

pub(crate) fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let slice = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

pub(crate) fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(read_u32(bytes, at)? as u64 | (read_u32(bytes, at.checked_add(4)?)? as u64) << 32)
}

/// Where the central directory is, and the end record that says so.
pub(crate) struct Directory {
    pub count: usize,
    pub offset: usize,
    /// Offset of the end-of-central-directory record.
    pub end: usize,
}

/// Find the end-of-central-directory record by scanning backwards for its
/// signature; a comment of up to 64 KiB may follow it. A record whose comment
/// length reaches exactly to the end of the file wins over one that merely
/// has the signature, which a comment can contain.
fn eocd(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 22 {
        return None;
    }
    let start = bytes.len().saturating_sub(22 + 0xFFFF);
    let mut fallback = None;
    for pos in (start..=bytes.len() - 22).rev() {
        if bytes[pos..pos + 4] != [0x50, 0x4B, 0x05, 0x06] {
            continue;
        }
        if read_u16(bytes, pos + 20).map(|len| pos + 22 + len as usize) == Some(bytes.len()) {
            return Some(pos);
        }
        fallback.get_or_insert(pos);
    }
    fallback
}

/// What is wrong when the end record and its comment do not reach exactly to
/// the end of the file. Android does not install such a file; other tools read
/// it as if nothing were wrong.
pub(crate) fn end_problem(bytes: &[u8]) -> Option<String> {
    let end = eocd(bytes)?;
    let expected = end + 22 + read_u16(bytes, end + 20)? as usize;
    match bytes.len().cmp(&expected) {
        std::cmp::Ordering::Equal => None,
        std::cmp::Ordering::Less => Some("the archive's comment is cut short".to_string()),
        std::cmp::Ordering::Greater => Some(format!(
            "{} bytes follow the end of the archive",
            bytes.len() - expected
        )),
    }
}

/// Read the end record, following it to the ZIP64 one when a field is
/// saturated.
pub(crate) fn central_directory(bytes: &[u8]) -> Option<Directory> {
    let end = eocd(bytes)?;
    let mut count = read_u16(bytes, end + 10)? as u64;
    let mut offset = read_u32(bytes, end + 16)? as u64;
    if count == 0xFFFF || offset == 0xFFFF_FFFF {
        let record = end
            .checked_sub(20)
            .filter(|at| read_u32(bytes, *at) == Some(0x0706_4B50))
            .and_then(|at| read_u64(bytes, at + 8))
            .and_then(|at| usize::try_from(at).ok())
            .filter(|at| read_u32(bytes, *at) == Some(0x0606_4B50));
        if let Some(at) = record {
            count = read_u64(bytes, at.checked_add(32)?)?;
            offset = read_u64(bytes, at.checked_add(48)?)?;
        }
    }
    Some(Directory {
        count: usize::try_from(count).ok()?,
        offset: usize::try_from(offset).ok()?,
        end,
    })
}

/// The 64-bit sizes and offset a ZIP64 extra field carries, for the fields
/// that are saturated in the 32-bit record.
fn zip64_fields(extra: &[u8], size: &mut u64, compressed: &mut u64, local: &mut u64) {
    let mut at = 0;
    while let (Some(id), Some(len)) = (read_u16(extra, at), read_u16(extra, at + 2)) {
        let body = at + 4;
        if id == 0x0001 {
            let mut cursor = body;
            for field in [size, compressed, local] {
                if *field == 0xFFFF_FFFF {
                    if let Some(value) = read_u64(extra, cursor) {
                        *field = value;
                    }
                    cursor += 8;
                }
            }
            return;
        }
        at = body + len as usize;
    }
}

/// The part of a member name inside its own APK: what follows `x.apk!/`.
pub fn member_name(name: &str) -> &str {
    name.rsplit_once("!/").map(|(_, rest)| rest).unwrap_or(name)
}

fn kind_of(name: &str) -> &'static str {
    let lower = member_name(name).to_ascii_lowercase();
    if lower.starts_with("lib/") && lower.ends_with(".so") {
        "native"
    } else if lower.starts_with("classes") && lower.ends_with(".dex") {
        "dex"
    } else if lower.ends_with(".hbc") || lower.ends_with("index.android.bundle") {
        "hermes"
    } else {
        "other"
    }
}

pub fn abi_of(name: &str) -> Option<String> {
    let rest = member_name(name).strip_prefix("lib/")?;
    let abi = rest.split('/').next()?;
    if abi.is_empty() {
        None
    } else {
        Some(abi.to_string())
    }
}

/// Anomaly notes kept per package; a hostile file can earn thousands.
const MAX_ANOMALIES: usize = 32;

fn note(anomalies: &mut Vec<String>, text: String) {
    if anomalies.len() < MAX_ANOMALIES {
        anomalies.push(text);
    }
}

/// Report a split that was left out. This goes first: smaller oddities may
/// already have filled the list.
fn note_unopened(anomalies: &mut Vec<String>, text: String) {
    anomalies.insert(0, text);
    anomalies.truncate(MAX_ANOMALIES);
}

/// Read one zip's central directory. A single broken entry ends the walk and
/// is reported as an anomaly instead of failing the package.
///
/// `limit` is how many entries the caller has room for; more is an error.
fn read_entries(bytes: &[u8], limit: usize) -> Result<(Vec<Entry>, Vec<String>), String> {
    let directory =
        central_directory(bytes).ok_or("not a zip archive (no end-of-central-directory record)")?;
    if directory.offset > bytes.len() {
        return Err("central directory points past the end of the file".to_string());
    }
    let mut anomalies = Vec::new();
    if let Some(problem) = end_problem(bytes) {
        note(&mut anomalies, format!("{problem}, which Android refuses"));
    }
    let mut entries: Vec<Entry> = Vec::with_capacity(directory.count.min(8192));
    let mut seen: HashSet<String> = HashSet::new();
    let mut cursor = directory.offset;
    let mut read = 0;
    while read < directory.count && read_u32(bytes, cursor) == Some(0x0201_4B50) {
        if read >= limit {
            return Err("not opened: the bundle has too many entries in all".to_string());
        }
        let (
            Some(flags),
            Some(method),
            Some(compressed),
            Some(size),
            Some(name_len),
            Some(extra_len),
            Some(comment_len),
            Some(local),
        ) = (
            read_u16(bytes, cursor + 8),
            read_u16(bytes, cursor + 10),
            read_u32(bytes, cursor + 20),
            read_u32(bytes, cursor + 24),
            read_u16(bytes, cursor + 28),
            read_u16(bytes, cursor + 30),
            read_u16(bytes, cursor + 32),
            read_u32(bytes, cursor + 42),
        )
        else {
            break;
        };
        let name_at = cursor + 46;
        let extra_at = name_at + name_len as usize;
        let extra_end = extra_at + extra_len as usize;
        let Some(name_bytes) = bytes.get(name_at..extra_at) else {
            break;
        };
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let (mut size, mut compressed, mut local) = (size as u64, compressed as u64, local as u64);
        if let Some(extra) = bytes.get(extra_at..extra_end) {
            zip64_fields(extra, &mut size, &mut compressed, &mut local);
        }
        let local_offset = usize::try_from(local).unwrap_or(usize::MAX);

        if flags & 1 != 0 {
            // Android ignores the flag; many unpackers stop on it.
            note(
                &mut anomalies,
                format!("'{name}' is marked encrypted, which Android ignores"),
            );
        }
        if method != 0 && method != 8 {
            note(
                &mut anomalies,
                format!("'{name}' uses compression method {method}, which Android reads as stored"),
            );
        }
        if name.starts_with('/') || name.split(['/', '\\']).any(|part| part == "..") {
            note(
                &mut anomalies,
                format!("'{name}' would unpack outside its folder"),
            );
        }
        match read_u16(bytes, local_offset.saturating_add(26))
            .filter(|_| read_u32(bytes, local_offset) == Some(0x0403_4B50))
        {
            Some(len) => {
                let at = local_offset + 30;
                if bytes.get(at..at + len as usize) != Some(name_bytes) {
                    note(
                        &mut anomalies,
                        format!("'{name}' has another name in its local header"),
                    );
                }
            }
            None => note(&mut anomalies, format!("'{name}' has no local header")),
        }
        if !name.ends_with('/') {
            if !seen.insert(name.clone()) {
                note(&mut anomalies, format!("'{name}' is in the package twice"));
            }
            entries.push(Entry {
                kind: kind_of(&name),
                name,
                size,
                compressed_size: compressed,
                method: match method {
                    0 => "stored",
                    8 => "deflate",
                    _ => "unknown",
                },
                local_offset,
                container: None,
            });
        }
        read += 1;
        cursor = extra_end + comment_len as usize;
    }
    if read != directory.count {
        anomalies.truncate(MAX_ANOMALIES - 1);
        anomalies.push(format!(
            "the end record promises {} entries but {read} are readable",
            directory.count
        ));
    }
    Ok((entries, anomalies))
}

/// APKs one bundle may hold, and how much memory its compressed splits may
/// take once inflated.
const MAX_PARTS: usize = 256;
const MAX_INFLATED_PARTS: usize = 768 * 1024 * 1024;
/// Entries all splits of a bundle may have together. A real app has tens of
/// thousands; each costs memory that its few bytes in the file do not suggest.
const MAX_BUNDLE_ENTRIES: usize = 500_000;

/// Replace a split bundle's `.apk` members by their own entries, named
/// `base.apk!/classes.dex`. A stored split is read in place; a deflated one is
/// inflated once and shared by its entries.
fn expand_bundle(
    bytes: &[u8],
    outer: Vec<Entry>,
    anomalies: &mut Vec<String>,
) -> (Vec<Entry>, Vec<Part>) {
    let mut kept = Vec::new();
    let mut opened: Vec<(bool, Part, Vec<Entry>)> = Vec::new();
    let mut inflated_total = 0usize;
    let mut entry_total = 0usize;
    // Where the splits opened so far sit in the file. No archiver writes two
    // members over the same bytes, and one that does is multiplying itself.
    let mut used: Vec<std::ops::Range<usize>> = Vec::new();
    for entry in outer {
        if crate::request::stopped() {
            break; // `open` reports it
        }
        if !entry.name.to_ascii_lowercase().ends_with(".apk") || opened.len() >= MAX_PARTS {
            kept.push(entry);
            continue;
        }
        match data_range(bytes, &entry) {
            Ok(place)
                if used
                    .iter()
                    .any(|u| u.start < place.end && place.start < u.end) =>
            {
                note_unopened(
                    anomalies,
                    format!("'{}' was not opened: it overlaps another split", entry.name),
                );
                kept.push(entry);
                continue;
            }
            Ok(place) => used.push(place),
            Err(_) => {} // reported below
        }
        let (range, inflated) = if entry.method == "deflate" {
            if entry.size.saturating_add(inflated_total as u64) > MAX_INFLATED_PARTS as u64 {
                note_unopened(
                    anomalies,
                    format!("'{}' was not opened: too large to inflate", entry.name),
                );
                kept.push(entry);
                continue;
            }
            match extract(bytes, &entry) {
                Ok(data) => {
                    inflated_total += data.len();
                    (0..data.len(), Some(Arc::new(data)))
                }
                Err(error) => {
                    note_unopened(anomalies, error);
                    kept.push(entry);
                    continue;
                }
            }
        } else {
            match data_range(bytes, &entry) {
                Ok(range) => (range, None),
                Err(error) => {
                    note_unopened(anomalies, error);
                    kept.push(entry);
                    continue;
                }
            }
        };
        let part = Part {
            name: entry.name.clone(),
            inflated,
            range,
        };
        let data = part.bytes(bytes);
        let (mut inner, notes) = match read_entries(data, MAX_BUNDLE_ENTRIES - entry_total) {
            Ok(found) => found,
            Err(error) => {
                note_unopened(anomalies, format!("'{}': {error}", entry.name));
                kept.push(entry);
                continue;
            }
        };
        entry_total += inner.len();
        for text in notes {
            note(anomalies, format!("{}: {text}", entry.name));
        }
        // Only the base has no `split` attribute on its `<manifest>`.
        let is_base = inner
            .iter()
            .find(|e| e.name == "AndroidManifest.xml")
            .and_then(|e| extract(data, e).ok())
            .and_then(|manifest| crate::axml::parse(&manifest).ok())
            .is_some_and(|root| root.name == "manifest" && root.attribute("split").is_none());
        for item in &mut inner {
            item.name = format!("{}!/{}", part.name, item.name);
            if part.inflated.is_none() {
                item.local_offset = item.local_offset.saturating_add(part.range.start);
            }
            item.container = part.inflated.clone();
        }
        opened.push((is_base, part, inner));
    }
    // Base first, so a lookup that takes the first match answers from it. A
    // bundletool archive holds several bases (one per ABI and standalone
    // builds); the plainest name is the one a device installs from.
    opened.sort_by_key(|(is_base, part, _)| {
        let file = part.name.rsplit('/').next().unwrap_or(&part.name);
        (
            !is_base,
            !matches!(file, "base.apk" | "base-master.apk" | "universal.apk"),
            part.name.starts_with("standalones/"),
        )
    });
    let mut entries = Vec::new();
    let mut parts = Vec::new();
    for (_, part, inner) in opened {
        entries.extend(inner);
        parts.push(part);
    }
    entries.extend(kept);
    (entries, parts)
}

/// Parse a package: an APK, or a bundle of split APKs. Returns an error only
/// for a buffer that is not a zip at all.
pub fn open(path: &str, bytes: &[u8]) -> Result<Package, String> {
    let (mut entries, mut anomalies) = read_entries(bytes, usize::MAX)?;
    let mut parts = Vec::new();
    let is_apk = entries.iter().any(|e| e.name == "AndroidManifest.xml");
    if !is_apk {
        (entries, parts) = expand_bundle(bytes, entries, &mut anomalies);
        crate::request::check()?;
    }
    let libraries = entries.iter().filter(|e| e.kind == "native").count();
    let dex_files = entries.iter().filter(|e| e.kind == "dex").count();
    let hermes_files = entries.iter().filter(|e| e.kind == "hermes").count();
    let mut abis: Vec<String> = entries
        .iter()
        .filter(|e| e.kind == "native")
        .filter_map(|e| abi_of(&e.name))
        .collect();
    abis.sort();
    abis.dedup();
    // 64-bit ABIs first: they are what a modern device actually runs.
    abis.sort_by_key(|abi| std::cmp::Reverse(abi.contains("64")));
    Ok(Package {
        path: path.to_string(),
        entries,
        libraries,
        dex_files,
        abis,
        hermes_files,
        anomalies,
        parts,
    })
}

/// Where an entry's raw data sits in the buffer that holds it.
fn data_range(source: &[u8], entry: &Entry) -> Result<std::ops::Range<usize>, String> {
    let header = entry.local_offset;
    if read_u32(source, header) != Some(0x0403_4B50) {
        return Err(format!("'{}' has no local header at {header}", entry.name));
    }
    let (Some(name_len), Some(extra_len)) =
        (read_u16(source, header + 26), read_u16(source, header + 28))
    else {
        return Err(format!("'{}' has a truncated local header", entry.name));
    };
    let start = header + 30 + name_len as usize + extra_len as usize;
    let fits = |len: u64| {
        usize::try_from(len)
            .ok()
            .and_then(|len| start.checked_add(len))
            .filter(|end| *end <= source.len())
    };
    let end = match entry.method {
        "deflate" => fits(entry.compressed_size),
        "stored" => fits(entry.size),
        // An unknown method is a trick to stop unpackers; one of the two
        // sizes is usually a lie as well.
        _ => fits(entry.size).or_else(|| fits(entry.compressed_size)),
    };
    end.map(|end| start..end)
        .ok_or_else(|| format!("'{}' runs past the end of the file", entry.name))
}

/// The uncompressed bytes of one entry.
pub fn extract(bytes: &[u8], entry: &Entry) -> Result<Vec<u8>, String> {
    let source: &[u8] = match &entry.container {
        Some(data) => data,
        None => bytes,
    };
    if entry.size > MAX_ENTRY {
        return Err(format!(
            "'{}' claims {} bytes; over the {} byte limit",
            entry.name, entry.size, MAX_ENTRY
        ));
    }
    let slice = &source[data_range(source, entry)?];
    if entry.method != "deflate" {
        return Ok(slice.to_vec());
    }
    // Do not trust the header's size for the allocation: a tiny hostile APK
    // can claim 512 MB. Grow from a small buffer as bytes actually inflate,
    // stop one byte past the claimed size, and reject a size that disagrees
    // with the header instead of returning truncated data.
    let mut out = Vec::with_capacity((entry.size as usize).min(1 << 20));
    flate2::read::DeflateDecoder::new(slice)
        .take(entry.size + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("cannot inflate '{}': {e}", entry.name))?;
    if out.len() as u64 != entry.size {
        return Err(format!(
            "'{}' inflates to {}{} bytes but the header claims {}",
            entry.name,
            if out.len() as u64 > entry.size {
                "at least "
            } else {
                ""
            },
            out.len(),
            entry.size
        ));
    }
    Ok(out)
}

/// Pick an entry: an explicit `name` (a `.so` or `classes.dex`, with or
/// without its folder), otherwise a native library for an ABI (`arm64-v8a`
/// etc.). Without an ABI, arm64 is preferred, then arm, then anything native.
/// An ABI the package does not carry is `None`, never another ABI's library.
pub fn pick_library<'a>(
    package: &'a Package,
    abi: Option<&str>,
    name: Option<&str>,
) -> Option<&'a Entry> {
    let of_abi = |entry: &Entry, wanted: &str| abi_of(&entry.name).as_deref() == Some(wanted);
    let natives = || {
        package
            .entries
            .iter()
            .filter(|e| e.kind == "native" && abi.is_none_or(|abi| of_abi(e, abi)))
    };
    let preferred = |suffix: Option<&str>| {
        let matches = |e: &&Entry| suffix.is_none_or(|suffix| e.name.ends_with(suffix));
        ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"]
            .into_iter()
            .find_map(|wanted| natives().filter(matches).find(|e| of_abi(e, wanted)))
            .or_else(|| natives().find(matches))
    };
    let Some(name) = name else {
        return preferred(None);
    };
    find(package, name).or_else(|| preferred(Some(&format!("/{name}"))))
}

/// One native library member with the ABI folder it lives in.
#[derive(Debug, Clone, serde::Serialize)]
pub struct NativeLibrary {
    pub name: String,
    pub abi: String,
    pub size: u64,
}

/// Header-level facts about one `classes*.dex`. The file is hashed but no
/// bytecode is parsed, so this stays cheap even for a 17k-class DEX.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DexInfo {
    pub name: String,
    pub size: u64,
    pub version: Option<String>,
    pub classes: u32,
    pub methods: u32,
    pub strings: u32,
    /// The header's Adler-32 and SHA-1 match the file. Android refuses a wrong
    /// checksum; a wrong signature means a tool edited the DEX without
    /// recomputing it. False as well when the declared size is not in the file.
    pub checksum_ok: bool,
    pub signature_ok: bool,
}

/// Read the ID counts out of a DEX header; `None` for anything that is not
/// a DEX (version 035–041 store the magic as `dex\n0NN\0`).
pub fn dex_header(bytes: &[u8]) -> Option<DexInfo> {
    if bytes.len() < 0x70 || bytes.get(..4)? != b"dex\n" || bytes.get(7) != Some(&0) {
        return None;
    }
    let version = std::str::from_utf8(bytes.get(4..7)?)
        .ok()
        .map(|v| v.to_string());
    let (checksum_ok, signature_ok) = crate::dex::integrity(bytes).unwrap_or((false, false));
    Some(DexInfo {
        name: String::new(),
        size: bytes.len() as u64,
        version,
        classes: read_u32(bytes, 0x60)?,
        methods: read_u32(bytes, 0x58)?,
        strings: read_u32(bytes, 0x38)?,
        checksum_ok,
        signature_ok,
    })
}

/// An entry by exact member name. In a split bundle a name without its APK
/// (`AndroidManifest.xml`) finds the base's member first.
pub fn find<'a>(package: &'a Package, name: &str) -> Option<&'a Entry> {
    let exact = package.entries.iter().find(|e| e.name == name);
    if exact.is_some() || package.parts.is_empty() {
        return exact;
    }
    package
        .entries
        .iter()
        .find(|e| e.name.contains("!/") && member_name(&e.name) == name)
}

/// Standard base64 with padding, for handing image bytes over the JSON bridge.
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let triple = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(triple >> 18) as usize & 0x3f] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(triple >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[triple as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

/// Everything phase one of APK support reports about a package.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Summary {
    pub path: String,
    pub package: Option<String>,
    pub version_name: Option<String>,
    pub version_code: Option<i64>,
    pub min_sdk: Option<i64>,
    pub target_sdk: Option<i64>,
    pub abis: Vec<String>,
    pub dex_files: Vec<String>,
    /// Hermes bundle members (`.hbc`, `index.android.bundle`), listed by name
    /// only; open one with the `hbc_*` tools to read it.
    pub hermes_files: Vec<String>,
    /// Per-DEX identity counts, read from each header.
    pub dex: Vec<DexInfo>,
    pub libraries: Vec<NativeLibrary>,
    pub signing: Signing,
    /// Packers, protections, frameworks and hooking libraries recognised by
    /// the names of the files the package ships.
    pub fingerprints: Vec<crate::fingerprints::Fingerprint>,
    /// The APKs of a split bundle, base first; empty for a plain APK.
    pub splits: Vec<String>,
    /// Zip structure oddities (see [`Package::anomalies`]).
    pub anomalies: Vec<String>,
    pub manifest: Option<crate::manifest::Manifest>,
    /// Why the manifest could not be read, when it could not.
    pub manifest_error: Option<String>,
    /// Named resources in `resources.arsc`, per type; absent without a table.
    pub resources: Option<ResourceSummary>,
    pub resources_error: Option<String>,
}

/// The parsed resource table of an APK. `resources.arsc` is optional in a
/// package, so a missing table is a plain error, not a parse failure.
pub fn resource_table(package: &Package, bytes: &[u8]) -> Result<crate::resources::Table, String> {
    let entry =
        find(package, "resources.arsc").ok_or("the package has no resources.arsc at its root")?;
    let data = extract(bytes, entry)?;
    crate::resources::parse(&data)
}

/// Counts of the named resources in an APK, per resource type.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ResourceSummary {
    pub total: usize,
    pub named: usize,
    pub types: std::collections::BTreeMap<String, usize>,
}

/// Read the manifest facts out of an APK buffer, resolving its references
/// through `resources.arsc` when the package has a readable one.
pub fn manifest(package: &Package, bytes: &[u8]) -> Result<crate::manifest::Manifest, String> {
    manifest_with(package, bytes, resource_table(package, bytes).ok().as_ref())
}

fn manifest_with(
    package: &Package,
    bytes: &[u8],
    table: Option<&crate::resources::Table>,
) -> Result<crate::manifest::Manifest, String> {
    let entry = find(package, "AndroidManifest.xml")
        .ok_or("the package has no AndroidManifest.xml at its root")?;
    crate::manifest::parse_with(&extract(bytes, entry)?, table)
}

/// A launcher icon taken out of the package: the manifest's choice when it is
/// a raster, otherwise the best raster sharing its name (an `<adaptive-icon>`
/// points at an XML, and the launcher itself falls back to a bitmap).
#[derive(Debug, Clone, serde::Serialize)]
pub struct Icon {
    /// Zip member the bytes came from.
    pub path: String,
    pub mime: String,
    pub size: usize,
    pub density: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    /// The manifest names an adaptive-icon XML rather than this file.
    pub adaptive: bool,
    /// The manifest's own value, unresolved.
    pub declared: Option<String>,
    /// Every raster with the chosen name, highest density first.
    pub candidates: Vec<String>,
    /// Base64 image bytes; `None` when the file is above `MAX_ICON_BYTES`.
    pub data_base64: Option<String>,
}

/// Refuse to inline an icon bigger than this into a JSON reply.
pub const MAX_ICON_BYTES: usize = 1024 * 1024;

fn raster_mime(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".png") {
        Some("image/png")
    } else if lower.ends_with(".webp") {
        Some("image/webp")
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        Some("image/jpeg")
    } else {
        None
    }
}

fn file_stem(name: &str) -> &str {
    let base = name.rsplit('/').next().unwrap_or(name);
    base.rsplit_once('.').map(|(stem, _)| stem).unwrap_or(base)
}

/// The density bucket a resource folder names (`res/mipmap-xxhdpi-v4` → `xxhdpi`).
fn density_token(name: &str) -> Option<String> {
    let dir = name.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
    let segment = dir.rsplit_once('/').map(|(_, last)| last).unwrap_or(dir);
    let token = segment
        .split_once('-')
        .map(|(_, rest)| rest.split('-').next().unwrap_or(""))?;
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

fn density_rank(name: &str) -> u32 {
    match density_token(name).as_deref() {
        Some("xxxhdpi") => 640,
        Some("xxhdpi") => 480,
        Some("xhdpi") => 320,
        Some("hdpi") => 240,
        Some("mdpi") => 160,
        Some("ldpi") => 120,
        Some("nodpi") => 100,
        _ => 0,
    }
}

/// Intrinsic size of a PNG (IHDR) or a WebP (VP8X/VP8L header); `None` for
/// anything else or a truncated header.
fn image_size(data: &[u8]) -> (Option<u32>, Option<u32>) {
    let be32 = |at: usize| -> Option<u32> {
        data.get(at..at + 4)
            .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    };
    if data.starts_with(&[0x89, b'P', b'N', b'G']) && data.len() >= 24 {
        return (be32(16), be32(20));
    }
    if data.len() >= 30 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        let le24 = |at: usize| -> Option<u32> {
            let s = data.get(at..at + 3)?;
            Some(s[0] as u32 | (s[1] as u32) << 8 | (s[2] as u32) << 16)
        };
        match &data[12..16] {
            b"VP8X" => return (le24(24).map(|w| w + 1), le24(27).map(|h| h + 1)),
            b"VP8L" if data.len() >= 25 && data[20] == 0x2f => {
                let bits = u32::from_le_bytes([data[21], data[22], data[23], data[24]]);
                return (Some((bits & 0x3fff) + 1), Some(((bits >> 14) & 0x3fff) + 1));
            }
            _ => {}
        }
    }
    (None, None)
}

/// Find the launcher icon and read its bytes.
pub fn icon(package: &Package, bytes: &[u8]) -> Result<Icon, String> {
    // An unreadable manifest only costs us the declared name; the fallback
    // scan below still finds the conventional launcher rasters.
    let declared = manifest(package, bytes).ok().and_then(|facts| facts.icon);
    let adaptive = declared
        .as_deref()
        .map(|path| path.to_ascii_lowercase().ends_with(".xml"))
        .unwrap_or(false);
    let stem = declared
        .as_deref()
        .map(file_stem)
        .filter(|stem| !stem.is_empty());

    let rasters = || {
        package.entries.iter().filter(|entry| {
            let name = member_name(&entry.name);
            // A resource-shortened package keeps its files outside `res/`.
            (name.starts_with("res/") || Some(name) == declared.as_deref())
                && raster_mime(name).is_some()
        })
    };
    let mut candidates: Vec<&Entry> = match stem {
        Some(stem) => rasters().filter(|e| file_stem(&e.name) == stem).collect(),
        None => Vec::new(),
    };
    if candidates.is_empty() {
        candidates = rasters()
            .filter(|e| matches!(file_stem(&e.name), "ic_launcher" | "app_icon" | "icon"))
            .collect();
    }
    if candidates.is_empty() {
        return Err(match declared.as_deref() {
            Some(path) if adaptive => format!(
                "the launcher icon is an adaptive icon ({path}) with no raster layer; nothing to extract"
            ),
            Some(path) => format!(
                "the declared launcher icon ({path}) has no raster file in the package"
            ),
            None => "the package declares no launcher icon and ships no raster one".to_string(),
        });
    }

    candidates.sort_by(|a, b| {
        density_rank(&b.name)
            .cmp(&density_rank(&a.name))
            .then_with(|| a.name.cmp(&b.name))
    });
    let chosen = candidates[0];
    let data = extract(bytes, chosen)?;
    let (width, height) = image_size(&data);
    Ok(Icon {
        path: chosen.name.clone(),
        mime: raster_mime(&chosen.name)
            .unwrap_or("application/octet-stream")
            .to_string(),
        size: data.len(),
        density: density_token(&chosen.name),
        width,
        height,
        adaptive,
        declared,
        candidates: candidates.iter().take(8).map(|e| e.name.clone()).collect(),
        data_base64: (data.len() <= MAX_ICON_BYTES).then(|| base64_encode(&data)),
    })
}

/// Summarise an APK: identity and SDK range, native libraries, DEX list and
/// signing. A missing or unreadable manifest is reported, not fatal.
pub fn summarize(path: &str, bytes: &[u8]) -> Result<Summary, String> {
    let package = open(path, bytes)?;
    let table = resource_table(&package, bytes);
    let (manifest, manifest_error) = match manifest_with(&package, bytes, table.as_ref().ok()) {
        Ok(manifest) => (Some(manifest), None),
        Err(error) => (None, Some(error)),
    };
    let mut dex_files: Vec<String> = package
        .entries
        .iter()
        .filter(|e| e.kind == "dex")
        .map(|e| e.name.clone())
        .collect();
    dex_files.sort();
    let mut dex = Vec::new();
    for name in &dex_files {
        let Some(entry) = find(&package, name) else {
            continue;
        };
        let Ok(data) = extract(bytes, entry) else {
            continue;
        };
        let Some(mut info) = dex_header(&data) else {
            continue;
        };
        info.name = name.clone();
        dex.push(info);
    }
    let mut libraries: Vec<NativeLibrary> = package
        .entries
        .iter()
        .filter(|e| e.kind == "native")
        .map(|e| NativeLibrary {
            name: e.name.clone(),
            abi: abi_of(&e.name).unwrap_or_default(),
            size: e.size,
        })
        .collect();
    libraries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut hermes_files: Vec<String> = package
        .entries
        .iter()
        .filter(|e| e.kind == "hermes")
        .map(|e| e.name.clone())
        .collect();
    hermes_files.sort();
    let signing = signing(bytes, &package);
    let (resources, resources_error) = match table {
        Ok(table) => (
            Some(ResourceSummary {
                total: table.entry_count(),
                named: table.type_counts().values().sum(),
                types: table.type_counts(),
            }),
            None,
        ),
        Err(error) => (None, Some(error)),
    };
    let detail = manifest.as_ref();
    Ok(Summary {
        path: package.path.clone(),
        package: detail.and_then(|m| m.package.clone()),
        version_name: detail.and_then(|m| m.version_name.clone()),
        version_code: detail.and_then(|m| m.version_code),
        min_sdk: detail.and_then(|m| m.min_sdk),
        target_sdk: detail.and_then(|m| m.target_sdk),
        abis: package.abis.clone(),
        dex_files,
        dex,
        hermes_files,
        libraries,
        signing,
        fingerprints: crate::fingerprints::detect(package.entries.iter().map(|e| e.name.as_str())),
        splits: package.parts.iter().map(|part| part.name.clone()).collect(),
        anomalies: package.anomalies.clone(),
        manifest,
        manifest_error,
        resources,
        resources_error,
    })
}
