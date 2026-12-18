//! Cross-layer string reference: the literal constants a package's DEX files
//! carry, classified, and which of them the same package's native libraries
//! also hold.
//!
//! Exact whole-string equality is the first pass — a reported `exact` string is
//! one the native code literally carries. A literal that only lives inside a
//! longer native string (a URL the native side builds with a suffix), or that
//! starts with a shorter native string (a format template), is reported as
//! `prefix`, with the longer side quoted in `fragment`. That is still a
//! containment test on text, not a data-flow analysis: it says the two layers
//! hold related text, not that a value flows between them.

use std::collections::{BTreeMap, BTreeSet};

/// Shortest DEX string considered; below this nearly everything matches.
pub const MIN_STRING: usize = 6;
/// Shortest literal tried for the prefix pass; shorter text matches far too
/// much to be worth a row.
pub const MIN_PREFIX: usize = 8;
/// How much longer than the literal a native string may be and still count as
/// carrying it — beyond this it is a blob, not a built-up copy of the literal.
pub const MAX_PREFIX_GROWTH: usize = 128;

/// Upper bound on DEX strings looked at, so a huge APK cannot stall the call.
const MAX_DEX_STRINGS: usize = 200_000;

/// A DEX string literal and the native libraries that also carry it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Shared {
    pub text: String,
    pub kind: String,
    pub native: Vec<String>,
    /// `exact` when a library carries the literal verbatim, `prefix` when the
    /// two strings only have one as a prefix of the other.
    pub via: String,
    /// For `prefix`, the longer of the two strings (the native one when it
    /// extends the literal, the literal when it starts with a native string).
    pub fragment: Option<String>,
}

/// The result of one cross-layer scan.
///
/// `shared` counts exact matches and `prefix` prefix-only matches, both across
/// the whole package, so they stay accurate when `limit` caps the returned
/// rows; `truncated` says that it did.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Report {
    pub dex_strings: usize,
    pub native_strings: usize,
    pub shared: usize,
    pub prefix: usize,
    pub returned: usize,
    pub truncated: bool,
    pub strings: Vec<Shared>,
}

/// What a literal looks like. This is a shape test on the text alone, so it
/// says nothing about whether the string is used.
pub fn classify(text: &str) -> &'static str {
    if text.starts_with("http://") || text.starts_with("https://") {
        "url"
    } else if text.parse::<std::net::Ipv4Addr>().is_ok() {
        "ipv4"
    } else if text.starts_with('L') && text.ends_with(';') && text.contains('/') {
        "class"
    } else if text.starts_with('/') && text.len() > 1 && !text.contains(char::is_whitespace) {
        "path"
    } else if looks_like_key(text) {
        "key"
    } else {
        "other"
    }
}

/// A hex or base64 blob long enough to be a key, a hash or a token.
fn looks_like_key(text: &str) -> bool {
    const BASE64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
    text.len() >= 20
        && text.is_ascii()
        && !text.contains(char::is_whitespace)
        && text.chars().all(|c| BASE64.contains(c))
}

/// The printable string literals of an ELF image, taken from its allocated
/// non-executable sections. A malformed image yields an empty set.
pub fn native_strings(elf: &[u8]) -> BTreeSet<String> {
    use object::{Object, ObjectSection};

    let mut out = BTreeSet::new();
    let Ok(file) = object::File::parse(elf) else {
        return out;
    };
    for section in file.sections() {
        let executable = match section.flags() {
            object::SectionFlags::Elf { sh_flags, .. } => sh_flags.0 & 0x4 != 0,
            _ => false,
        };
        if executable {
            continue;
        }
        let Ok(data) = section.data() else {
            continue;
        };
        scan(data, MIN_STRING, &mut out);
    }
    out
}

fn scan(data: &[u8], min: usize, out: &mut BTreeSet<String>) {
    let mut start = 0usize;
    for (index, byte) in data.iter().enumerate() {
        let printable = (0x20..0x7f).contains(byte) || *byte == b'\t';
        if printable {
            continue;
        }
        if index.saturating_sub(start) >= min {
            if let Ok(text) = std::str::from_utf8(&data[start..index]) {
                out.insert(text.to_string());
            }
        }
        start = index + 1;
    }
}

/// Kinds worth the prefix pass: shapes that name an endpoint, a path or a
/// secret. A class descriptor or a bare word would match half a library.
fn prefix_worthy(kind: &str) -> bool {
    matches!(kind, "url" | "ipv4" | "path" | "key")
}

/// Whether a literal is distinctive enough for a prefix hit to mean anything.
/// A CamelCase method name (`getEncodedPrivateKeyInfo`) shares prefixes with
/// half a library's symbol table, so a literal that is a bare identifier only
/// counts when it is a long blob. Real endpoints and paths carry separators.
fn distinctive(text: &str) -> bool {
    text.contains(['.', '/', ':', '@', '=', '?', '&', '%'])
        || (text.len() >= 32 && !text.contains(char::is_whitespace))
}

/// The native string related to `text` by a prefix, if any: either a native
/// string that starts with the literal, or the longest native string the
/// literal starts with. Both directions are cheap — the first is a range scan
/// of the sorted set, the second a handful of exact lookups.
fn prefix_match<'a, 't: 'a>(text: &'t str, union: &BTreeSet<&'a str>) -> Option<&'a str> {
    if let Some(candidate) = union.range(text..).next() {
        if candidate.starts_with(text) && candidate.len() <= text.len() + MAX_PREFIX_GROWTH {
            return Some(candidate);
        }
    }
    let mut longest: Option<&'a str> = None;
    for (index, _) in text.char_indices().skip(1) {
        if index < MIN_PREFIX {
            continue;
        }
        if let Some(found) = union.get(&text[..index]) {
            longest = Some(found);
        }
    }
    longest
}

fn holders_of(text: &str, native: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    native
        .iter()
        .filter(|(_, strings)| strings.contains(text))
        .map(|(name, _)| name.clone())
        .collect()
}

/// Compare DEX literals with the native libraries' own strings.
///
/// `dex` holds every literal across the package's DEX files; `native` maps a
/// library entry name to its string set. `search` is a case-insensitive
/// substring of the literal, `kinds` keeps only those shapes, and `limit` caps
/// the returned rows.
pub fn compare(
    dex: &BTreeSet<String>,
    native: &BTreeMap<String, BTreeSet<String>>,
    search: Option<&str>,
    kinds: Option<&[String]>,
    limit: usize,
) -> Report {
    let union: BTreeSet<&str> = native
        .values()
        .flat_map(|strings| strings.iter().map(String::as_str))
        .collect();
    let needle = search.map(|text| text.to_lowercase());
    let mut rows = Vec::new();
    let mut shared = 0usize;
    let mut prefix_hits = 0usize;
    for text in dex {
        if text.len() < MIN_STRING {
            continue;
        }
        let kind = classify(text);
        if let Some(kinds) = kinds {
            if !kinds.iter().any(|wanted| wanted == kind) {
                continue;
            }
        }
        if let Some(needle) = &needle {
            if !text.to_lowercase().contains(needle.as_str()) {
                continue;
            }
        }
        let (holders, via, fragment) = if union.contains(text.as_str()) {
            shared += 1;
            (holders_of(text, native), "exact", None)
        } else if prefix_worthy(kind) && text.len() >= MIN_PREFIX && distinctive(text) {
            match prefix_match(text, &union) {
                Some(partner) => {
                    prefix_hits += 1;
                    let longer = if partner.len() > text.len() {
                        partner
                    } else {
                        text.as_str()
                    };
                    (
                        holders_of(partner, native),
                        "prefix",
                        Some(longer.to_string()),
                    )
                }
                None => (Vec::new(), "", None),
            }
        } else {
            (Vec::new(), "", None)
        };
        rows.push(Shared {
            text: text.clone(),
            kind: kind.to_string(),
            native: holders,
            via: via.to_string(),
            fragment,
        });
    }
    rows.sort_by(|a, b| {
        b.native
            .len()
            .cmp(&a.native.len())
            .then_with(|| a.text.cmp(&b.text))
    });
    let matched = rows.len();
    rows.truncate(limit);
    Report {
        dex_strings: dex.len(),
        native_strings: union.len(),
        shared,
        prefix: prefix_hits,
        returned: rows.len(),
        truncated: matched > rows.len(),
        strings: rows,
    }
}

/// Read every DEX string literal in a package buffer, capped so a hostile
/// package cannot make the call unbounded.
pub fn dex_strings(package: &crate::apk::Package, bytes: &[u8]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for entry in &package.entries {
        if entry.kind != "dex" {
            continue;
        }
        if out.len() >= MAX_DEX_STRINGS {
            break;
        }
        let Ok(data) = crate::apk::extract(bytes, entry) else {
            continue;
        };
        let Ok(strings) = crate::link::dex_string_literals(&data) else {
            continue;
        };
        for string in strings {
            out.insert(string);
            if out.len() >= MAX_DEX_STRINGS {
                break;
            }
        }
    }
    out
}
