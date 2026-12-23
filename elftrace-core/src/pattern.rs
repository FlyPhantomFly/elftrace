//! Byte patterns with wildcards, and the search for them that `find_pattern` and
//! the app's Hex tab share.

use crate::elf_parser::ElfContext;
use object::{Object, ObjectSegment};
use serde::Serialize;

/// One token of a wildcard pattern: byte value, byte mask, and bits that must
/// be clear — enough to express `ff`, `f?` / `?f` nibble wildcards and `??`.
pub struct PatternByte {
    value: u8,
    mask: u8,
}

/// Reads `ff 03 ?? f?` or `ff0301d1`.
pub fn parse(pattern: &str) -> Result<Vec<PatternByte>, String> {
    let mut out = Vec::new();
    let mut tokens: Vec<String> = pattern.split_whitespace().map(str::to_string).collect();
    // A single compact token like "ff0301d1" is also accepted.
    if tokens.len() == 1 && tokens[0].len() > 2 && !tokens[0].contains('?') {
        let compact = &tokens[0];
        if !compact.len().is_multiple_of(2) || !compact.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("pattern: a compact pattern needs an even number of hex digits".into());
        }
        tokens = (0..compact.len())
            .step_by(2)
            .map(|i| compact[i..i + 2].to_string())
            .collect();
    }
    for token in tokens {
        if token.len() != 2 {
            return Err(format!(
                "pattern: '{token}' is not a byte; write two characters, e.g. ff, f?, ?f or ??"
            ));
        }
        let mut value = 0u8;
        let mut mask = 0u8;
        for (index, ch) in token.chars().enumerate() {
            let shift = if index == 0 { 4 } else { 0 };
            if let Some(digit) = ch.to_digit(16) {
                value |= (digit as u8) << shift;
                mask |= 0x0f << shift;
            } else if ch != '?' {
                return Err(format!("pattern: '{token}' has a non-hex character '{ch}'"));
            }
        }
        out.push(PatternByte { value, mask });
    }
    if out.is_empty() {
        return Err("pattern: give at least one byte".into());
    }
    Ok(out)
}

fn matches(haystack: &[u8], pattern: &[PatternByte]) -> bool {
    haystack.len() >= pattern.len()
        && pattern
            .iter()
            .zip(haystack)
            .all(|(want, byte)| byte & want.mask == want.value & want.mask)
}

/// The longest run of bytes a pattern gives in full: `(position, bytes)`.
fn longest_fixed_run(pattern: &[PatternByte]) -> (usize, Vec<u8>) {
    let mut best = (0, Vec::new());
    let mut run = Vec::new();
    for (index, byte) in pattern.iter().enumerate() {
        if byte.mask == 0xff {
            run.push(byte.value);
            if run.len() > best.1.len() {
                best = (index + 1 - run.len(), run.clone());
            }
        } else {
            run.clear();
        }
    }
    best
}

/// The bytes of [text] as they are, for a search without wildcards.
pub fn from_text(text: &str) -> Result<Vec<PatternByte>, String> {
    if text.is_empty() {
        return Err("pattern: give at least one character".into());
    }
    Ok(text
        .bytes()
        .map(|value| PatternByte { value, mask: 0xff })
        .collect())
}

/// Where [pattern] occurs in [data], overlapping matches included: the first
/// [max] offsets, and whether there are more. Cancellable.
pub fn find(
    data: &[u8],
    pattern: &[PatternByte],
    max: usize,
) -> Result<(Vec<usize>, bool), String> {
    // Search for the longest run without wildcards, then check the rest.
    let (anchor_at, anchor) = longest_fixed_run(pattern);
    let mut found = Vec::new();
    let mut index = 0usize;
    // In steps, so a cancel is seen on a huge section.
    const STEP: usize = 16 << 20;
    while index + pattern.len() <= data.len() {
        crate::request::check()?;
        crate::request::progress(index as u64, data.len() as u64, "scanning");
        let until = index
            .saturating_add(STEP)
            .min(data.len() - pattern.len() + 1);
        let hits: Box<dyn Iterator<Item = usize>> = if anchor.is_empty() {
            Box::new(index..until)
        } else {
            let window = &data[index + anchor_at..until - 1 + anchor_at + anchor.len()];
            let from = index;
            Box::new(crate::scanner::find_overlapping(window, &anchor).map(move |hit| from + hit))
        };
        for hit in hits {
            if !matches(&data[hit..], pattern) {
                continue;
            }
            if found.len() == max {
                return Ok((found, true));
            }
            found.push(hit);
        }
        index = until;
    }
    Ok((found, false))
}

#[derive(Debug, Serialize)]
pub struct FileMatches {
    /// Virtual addresses, lowest first.
    pub matches: Vec<u64>,
    /// There are more than were asked for.
    pub truncated: bool,
}

/// Searches everything the library maps from its file, edits included.
pub fn find_mapped(
    ctx: &ElfContext,
    pattern: &[PatternByte],
    max: usize,
) -> Result<FileMatches, String> {
    let file = object::File::parse(&*ctx.raw).map_err(|e| e.to_string())?;
    let mut mapped: Vec<(u64, &[u8])> = file
        .segments()
        .filter_map(|segment| {
            let (offset, size) = segment.file_range();
            let start = usize::try_from(offset).ok()?;
            let end = start
                .saturating_add(usize::try_from(size).unwrap_or(usize::MAX))
                .min(ctx.raw.len());
            Some((segment.address(), ctx.raw.get(start..end)?))
        })
        .collect();
    mapped.sort_by_key(|(address, _)| *address);
    let mut found: Vec<u64> = Vec::new();
    let mut truncated = false;
    for (address, data) in mapped {
        let (hits, more) = find(data, pattern, max - found.len())?;
        found.extend(hits.iter().map(|&hit| address.wrapping_add(hit as u64)));
        if more {
            truncated = true;
            break;
        }
    }
    Ok(FileMatches {
        matches: found,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_accept_bytes_nibble_wildcards_and_compact_hex() {
        let pat = parse("ff 03 ?? f?").expect("valid pattern");
        assert_eq!(pat.len(), 4);
        assert_eq!((pat[0].value, pat[0].mask), (0xff, 0xff));
        assert_eq!((pat[1].value, pat[1].mask), (0x03, 0xff));
        assert_eq!(pat[2].mask, 0x00, "?? must match anything");
        assert_eq!((pat[3].value, pat[3].mask), (0xf0, 0xf0));
        assert!(matches(&[0xff, 0x03, 0x00, 0xf9], &pat));
        assert!(!matches(&[0xff, 0x03, 0x00, 0x08], &pat));

        let compact = parse("ff0301d1").expect("compact hex");
        assert_eq!(compact.len(), 4);
        assert_eq!(compact[3].value, 0xd1);

        assert!(parse("ff 03 zz").is_err(), "non-hex must be refused");
        assert!(parse("ff 0").is_err(), "a short token must be refused");
        assert!(parse("   ").is_err(), "an empty pattern must be refused");
    }

    #[test]
    fn text_is_searched_as_it_is() {
        let data = b"cafe \xca\xfe ?? caf\xc3\xa9";
        let at = |pattern: Vec<PatternByte>| find(data, &pattern, 9).expect("search").0;
        assert_eq!(at(from_text("cafe").expect("text")), [0]);
        assert_eq!(at(parse("cafe").expect("bytes")), [5]);
        assert_eq!(at(from_text("??").expect("text")), [8]);
        assert_eq!(at(from_text("caf\u{e9}").expect("text")), [11]);
        assert!(from_text("").is_err());
    }

    #[test]
    fn matches_overlap_and_stop_at_the_limit() {
        let pattern = parse("aa ??").expect("pattern");
        assert_eq!(
            find(&[0xaa; 5], &pattern, 9),
            Ok((vec![0, 1, 2, 3], false)),
            "the last byte has no byte after it"
        );
        assert_eq!(find(&[0xaa; 5], &pattern, 2), Ok((vec![0, 1], true)));
        assert_eq!(find(&[0xaa; 3], &pattern, 2), Ok((vec![0, 1], false)));
        assert_eq!(find(&[0xaa], &pattern, 2), Ok((vec![], false)));
    }

    #[test]
    fn the_whole_library_is_searched_by_address() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/jni_sample.so");
        let ctx = ElfContext::open(path).expect("fixture");
        let search =
            |pattern: &[PatternByte], max| find_mapped(&ctx, pattern, max).expect("search");

        let header = search(&parse("7f 45 4c 46").expect("bytes"), 10);
        assert_eq!(header.matches[0], 0, "the file header is mapped at 0");

        let name = search(&from_text("JNI_OnLoad").expect("text"), 10);
        assert!(!name.matches.is_empty());
        for address in &name.matches {
            let offset = ctx.vaddr_to_offset(*address).expect("mapped") as usize;
            assert_eq!(&ctx.raw[offset..offset + 10], b"JNI_OnLoad");
        }

        // More than the 2 KB the Hex tab shows, in more than one segment.
        let zeros = search(&parse("00").expect("bytes"), usize::MAX);
        assert!(!zeros.truncated && zeros.matches.windows(2).all(|w| w[0] < w[1]));
        assert!(
            zeros.matches.last() > Some(&0x1_0000),
            "only the first segment was searched"
        );
        let some = search(&parse("00").expect("bytes"), 3);
        assert!(some.truncated);
        assert_eq!(some.matches, zeros.matches[..3]);
    }
}
