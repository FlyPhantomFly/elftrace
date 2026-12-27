//! Deobfuscation helpers shared by the MCP tools `decode_string` and
//! `deobf_scan`: XOR/RC4/Base64/Hex decoding, automatic suspicious-string
//! decoding, stack-string reconstruction, anti-debug/OLLVM pattern scanning
//! and decryptor emulation.

use crate::elf_parser::ElfContext;
use crate::model::{CodeInsItem, ElfInfo, FullListing, SDataItem, SymsDTO};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

// ---------------------------------------------------------------------------
// Basic codecs
// ---------------------------------------------------------------------------

pub fn parse_hex_bytes(text: &str) -> Option<Vec<u8>> {
    let mut clean: Vec<u8> = Vec::new();
    let mut chars = text.trim().chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_whitespace() || c == ',' || c == ':' || c == '-' {
            continue;
        }
        if c == '0' && matches!(chars.peek(), Some('x') | Some('X')) {
            chars.next();
            continue;
        }
        if let Some(d) = c.to_digit(16) {
            clean.push(d as u8);
        } else {
            return None;
        }
    }
    if clean.is_empty() || !clean.len().is_multiple_of(2) {
        return None;
    }
    Some(clean.chunks(2).map(|p| (p[0] << 4) | p[1]).collect())
}

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

pub fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let compact: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if compact.len() < 4 || !compact.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(compact.len() / 4 * 3);
    for chunk in compact.chunks(4) {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 {
                    return None;
                }
                vals[i] = b64_val(b)?;
            }
        }
        if pad > 2 {
            return None;
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad < 1 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Some(out)
}

fn looks_base64(text: &str) -> bool {
    let t = text.trim();
    t.len() >= 4
        && t.len().is_multiple_of(4)
        && t.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b == b'+'
                || b == b'/'
                || b == b'='
                || b == b'-'
                || b == b'_'
        })
        && t.bytes()
            .any(|b| b.is_ascii_uppercase() || b == b'+' || b == b'/' || b == b'=')
}

fn looks_hex(text: &str) -> bool {
    let t = text.trim();
    t.len() >= 8 && t.len().is_multiple_of(2) && t.bytes().all(|b| b.is_ascii_hexdigit())
}

fn looks_suspicious(text: &str) -> bool {
    let t = text.trim();
    if t.len() < 5 {
        return false;
    }
    if looks_base64(t) || looks_hex(t) {
        return true;
    }
    let letters = t.chars().filter(|c| c.is_alphabetic()).count();
    if letters >= 4 {
        let vowels = t
            .chars()
            .filter(|c| "aeiou".contains(c.to_ascii_lowercase()))
            .count();
        if (vowels as f32) / (letters as f32) < 0.12 {
            return true;
        }
    }
    let weird = t
        .chars()
        .filter(|c| !c.is_alphanumeric() && !" _-./:%".contains(*c))
        .count();
    t.len() >= 8 && weird * 4 >= t.len()
}

pub fn printable_score(bytes: &[u8]) -> f32 {
    if bytes.is_empty() {
        return 0.0;
    }
    let limit = bytes.len().min(4096);
    let mut score = 0.0f32;
    for &b in &bytes[..limit] {
        score += match b {
            b'a'..=b'z' => 2.2,
            b'A'..=b'Z' => 1.9,
            b' ' => 2.0,
            b'0'..=b'9' => 1.4,
            0x21..=0x7E => 1.0,
            b'\n' | b'\t' => 0.3,
            _ => -4.0,
        };
    }
    score / limit as f32
}

fn printable_ratio(bytes: &[u8]) -> f32 {
    if bytes.is_empty() {
        return 0.0;
    }
    let ok = bytes
        .iter()
        .filter(|&&b| (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\t')
        .count();
    ok as f32 / bytes.len() as f32
}

fn decent_text(bytes: &[u8]) -> bool {
    if bytes.len() < 4 || printable_ratio(bytes) < 0.9 {
        return false;
    }
    let s = String::from_utf8_lossy(bytes);
    s.chars().filter(|c| c.is_alphabetic()).count() >= 2
}

pub fn render_text(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        match b {
            b'\n' => out.push('\n'),
            b'\r' => {}
            b'\t' => out.push('\t'),
            0x20..=0x7E => out.push(b as char),
            _ => out.push_str(&format!("\\x{:02x}", b)),
        }
    }
    out
}

fn render_key(key: &[u8]) -> String {
    key.iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

fn xor_repeating(bytes: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return bytes.to_vec();
    }
    bytes
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i % key.len()])
        .collect()
}

fn rc4(data: &[u8], key: &[u8]) -> Vec<u8> {
    let mut s = [0u8; 256];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) & 0xFF;
        s.swap(i, j);
    }
    let mut i = 0usize;
    j = 0;
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        i = (i + 1) & 0xFF;
        j = (j + s[i] as usize) & 0xFF;
        s.swap(i, j);
        let k = s[(s[i] as usize + s[j] as usize) & 0xFF];
        out.push(b ^ k);
    }
    out
}

fn parse_key(text: &str) -> Vec<u8> {
    let trimmed = text.trim();
    if let Some(rest) = trimmed
        .strip_prefix("hex:")
        .or_else(|| trimmed.strip_prefix("HEX:"))
    {
        if let Some(bytes) = parse_hex_bytes(rest) {
            return bytes;
        }
        return rest.as_bytes().to_vec();
    }
    if (trimmed.starts_with("0x") || trimmed.starts_with("0X"))
        && trimmed.len() > 2
        && trimmed.len().is_multiple_of(2)
    {
        if let Some(bytes) = parse_hex_bytes(trimmed) {
            return bytes;
        }
    }
    let bytes = trimmed.as_bytes().to_vec();
    if bytes.is_empty() {
        vec![0]
    } else {
        bytes
    }
}

fn brute_single(bytes: &[u8]) -> Vec<(u8, f32, Vec<u8>)> {
    let mut scored: Vec<(u8, f32, Vec<u8>)> = (1..=255u16)
        .map(|k| {
            let key = k as u8;
            let out: Vec<u8> = bytes.iter().map(|&b| b ^ key).collect();
            let score = printable_score(&out);
            (key, score, out)
        })
        .collect();
    scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    scored.truncate(15);
    scored
}

fn brute_two(bytes: &[u8]) -> Vec<(u8, u8, f32, Vec<u8>)> {
    let sample = &bytes[..bytes.len().min(256)];
    let mut scored: Vec<(u8, u8, f32)> = Vec::with_capacity(1024);
    for a in 0..=255u16 {
        for b in 0..=255u16 {
            let mut score = 0.0f32;
            for (i, &byte) in sample.iter().enumerate() {
                let key = if i & 1 == 0 { a as u8 } else { b as u8 };
                let v = byte ^ key;
                score += match v {
                    b'a'..=b'z' => 2.2,
                    b'A'..=b'Z' => 1.9,
                    b' ' => 2.0,
                    b'0'..=b'9' => 1.4,
                    0x21..=0x7E => 1.0,
                    _ => -4.0,
                };
            }
            scored.push((a as u8, b as u8, score / sample.len() as f32));
        }
    }
    scored.sort_by(|x, y| y.2.partial_cmp(&x.2).unwrap_or(std::cmp::Ordering::Equal));
    scored.truncate(10);
    scored
        .into_iter()
        .map(|(a, b, score)| {
            let out = xor_repeating(bytes, &[a, b]);
            (a, b, score, out)
        })
        .collect()
}

/// The `decode_string` MCP tool: decode user-supplied text/hex/base64.
pub fn decode_tool(args: &Value) -> Result<Value, String> {
    let input = args
        .get("input")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing 'input' string".to_string())?;
    let mode = args
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("auto")
        .to_lowercase();
    let key_text = args.get("key").and_then(Value::as_str).unwrap_or("");
    let hex_input = args.get("hex").and_then(Value::as_bool).unwrap_or(false)
        || args
            .get("input_format")
            .and_then(Value::as_str)
            .map(|f| f.eq_ignore_ascii_case("hex"))
            .unwrap_or(false);
    let brute_two_flag = args
        .get("brute_two")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let trimmed = input.trim();
    let bytes: Vec<u8> = if hex_input {
        parse_hex_bytes(trimmed).ok_or_else(|| "invalid hex input".to_string())?
    } else {
        match mode.as_str() {
            "base64" => decode_base64(trimmed).ok_or_else(|| "invalid base64 input".to_string())?,
            "hex" => parse_hex_bytes(trimmed).ok_or_else(|| "invalid hex input".to_string())?,
            _ => {
                let spaced =
                    trimmed.contains(' ') || trimmed.contains(',') || trimmed.contains(':');
                let starts_0x = trimmed.starts_with("0x") || trimmed.starts_with("0X");
                if let Some(hex) = parse_hex_bytes(trimmed).filter(|_| spaced || starts_0x) {
                    hex
                } else if looks_base64(trimmed) {
                    decode_base64(trimmed).unwrap_or_else(|| trimmed.as_bytes().to_vec())
                } else {
                    trimmed.as_bytes().to_vec()
                }
            }
        }
    };
    if bytes.is_empty() {
        return Err("empty input".to_string());
    }

    let mut results: Vec<Value> = Vec::new();
    let status: String;
    match mode.as_str() {
        "base64" => {
            results.push(json!({"label": format!("Base64 decoded ({} bytes)", bytes.len()), "text": render_text(&bytes)}));
            results.push(json!({"label": "Hex", "text": bytes.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ")}));
            status = format!("Decoded {} bytes", bytes.len());
        }
        "hex" => {
            results.push(json!({"label": format!("Hex decoded ({} bytes)", bytes.len()), "text": render_text(&bytes)}));
            status = format!("Decoded {} bytes", bytes.len());
        }
        "rc4" => {
            if key_text.is_empty() {
                return Err("RC4 needs a key (text or hex:...)".to_string());
            }
            let key = parse_key(key_text);
            let out = rc4(&bytes, &key);
            results.push(json!({
                "label": format!("RC4 key {} ({} bytes)", render_key(&key), out.len()),
                "text": render_text(&out)
            }));
            results.push(json!({"label": "Hex", "text": out.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ")}));
            status = format!("RC4 decrypted {} bytes", out.len());
        }
        _ => {
            if !key_text.is_empty() {
                let key = parse_key(key_text);
                let out = xor_repeating(&bytes, &key);
                results.push(json!({
                    "label": format!("XOR key {}", render_key(&key)),
                    "text": render_text(&out)
                }));
                status = format!("XOR with {}-byte key", key.len());
            } else if brute_two_flag && bytes.len() <= 2048 {
                for (a, b, score, out) in brute_two(&bytes) {
                    results.push(json!({
                        "label": format!("XOR 2-byte key {:02x} {:02x}  (score {:.2})", a, b, score),
                        "text": render_text(&out)
                    }));
                }
                status = "Brute forced 65536 2-byte XOR keys".to_string();
            } else {
                for (key, score, out) in brute_single(&bytes) {
                    let key_label = if (0x20..=0x7E).contains(&key) {
                        format!("0x{:02x} '{}'", key, key as char)
                    } else {
                        format!("0x{:02x}", key)
                    };
                    results.push(json!({
                        "label": format!("XOR {}  (score {:.2})", key_label, score),
                        "text": render_text(&out)
                    }));
                }
                status = "Brute forced 255 single-byte XOR keys".to_string();
            }
        }
    }
    Ok(json!({"results": results, "status": status}))
}

// ---------------------------------------------------------------------------
// Automatic string decode
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedString {
    pub address: String,
    pub original: String,
    pub text: String,
    pub label: String,
    pub source: String,
}

fn auto_decode_strings(strings: &[SDataItem]) -> Vec<DecodedString> {
    let mut out: Vec<DecodedString> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut examined = 0usize;
    for item in strings {
        if out.len() >= 150 || examined >= 6000 {
            break;
        }
        let original = &item.string;
        if original.len() < 5 || original.len() > 200 {
            continue;
        }
        examined += 1;
        let bytes = original.as_bytes();
        let orig_score = printable_score(bytes);
        let suspicious = looks_suspicious(original);
        let addr = format!("0x{:08X}", item.vaddr);

        if looks_base64(original.trim()) {
            if let Some(decoded) = decode_base64(original.trim()) {
                if decent_text(&decoded) {
                    let text = render_text(&decoded);
                    if text != *original && seen.insert(format!("{}:{}", item.vaddr, text)) {
                        out.push(DecodedString {
                            address: addr.clone(),
                            original: original.clone(),
                            text,
                            label: "Base64".to_string(),
                            source: "strings".to_string(),
                        });
                    }
                }
            }
        }
        if looks_hex(original.trim()) {
            if let Some(decoded) = parse_hex_bytes(original.trim()) {
                if decent_text(&decoded) {
                    let text = render_text(&decoded);
                    if text != *original && seen.insert(format!("{}:{}", item.vaddr, text)) {
                        out.push(DecodedString {
                            address: addr.clone(),
                            original: original.clone(),
                            text,
                            label: "Hex".to_string(),
                            source: "strings".to_string(),
                        });
                    }
                }
            }
        }
        let no_spaces = original.len() <= 40 && !original.contains(' ');
        if suspicious || no_spaces {
            let hits = brute_single(bytes);
            if let Some((key, score, best)) = hits.first() {
                if *score >= 1.55 && *score >= orig_score + 0.7 && decent_text(best) {
                    let text = render_text(best);
                    if text != *original && seen.insert(format!("{}:{}", item.vaddr, text)) {
                        let key_label = if (0x20..=0x7E).contains(key) {
                            format!("XOR 0x{:02x} '{}'", key, *key as char)
                        } else {
                            format!("XOR 0x{:02x}", key)
                        };
                        out.push(DecodedString {
                            address: addr,
                            original: original.clone(),
                            text,
                            label: key_label,
                            source: "strings".to_string(),
                        });
                    }
                }
            }
        }
    }
    out.sort_by_key(|d| d.address.clone());
    out
}

// ---------------------------------------------------------------------------
// Stack strings (AArch64/ARM32 mov/movk + str*, x86 mov [rsp/rbp], imm)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackString {
    pub address: String,
    pub text: String,
}

fn parse_imm(raw: &str) -> Option<i64> {
    let mut t = raw.trim().to_lowercase();
    t = t.trim_start_matches('#').to_string();
    if t.is_empty() {
        return None;
    }
    let mut neg = false;
    if let Some(rest) = t.strip_prefix('-') {
        neg = true;
        t = rest.to_string();
    } else if let Some(rest) = t.strip_prefix('+') {
        t = rest.to_string();
    }
    let value = if let Some(hex) = t.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()?
    } else if let Some(bin) = t.strip_prefix("0b") {
        i64::from_str_radix(bin, 2).ok()?
    } else {
        t.parse::<i64>().ok()?
    };
    Some(if neg { -value } else { value })
}

fn norm_reg(raw: &str) -> String {
    raw.trim()
        .to_lowercase()
        .trim_start_matches('#')
        .to_string()
}

fn parse_shift(text: &str) -> i64 {
    let t: String = text
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if let Some(pos) = t.find("lsl") {
        let digits: String = t[pos + 3..]
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        return digits.parse::<i64>().unwrap_or(0);
    }
    0
}

fn scan_stack_strings(full: &FullListing) -> Vec<StackString> {
    let mut out: Vec<StackString> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut insns: Vec<&CodeInsItem> = full.instructions.iter().collect();
    insns.sort_by_key(|i| i.address);
    let mut headers: Vec<(u64, String)> = full
        .headers
        .iter()
        .map(|h| (h.address, h.name.clone()))
        .collect();
    headers.sort_by_key(|h| h.0);

    let mut regs: HashMap<String, u64> = HashMap::new();
    let mut ptrs: HashMap<String, (i64, i64)> = HashMap::new();
    let mut slots: BTreeMap<(i64, i64), u8> = BTreeMap::new();
    let mut slot_addr: HashMap<(i64, i64), u64> = HashMap::new();

    fn flush(
        regs: &mut HashMap<String, u64>,
        ptrs: &mut HashMap<String, (i64, i64)>,
        slots: &mut BTreeMap<(i64, i64), u8>,
        slot_addr: &mut HashMap<(i64, i64), u64>,
        out: &mut Vec<StackString>,
        seen: &mut HashSet<String>,
    ) {
        if !slots.is_empty() {
            let mut text = String::new();
            let mut start_addr = 0u64;
            let mut prev: Option<(i64, i64)> = None;
            let emit = |text: &mut String,
                        start: u64,
                        out: &mut Vec<StackString>,
                        seen: &mut HashSet<String>| {
                if text.chars().count() >= 4 && seen.insert(text.clone()) && out.len() < 300 {
                    out.push(StackString {
                        address: format!("0x{:08X}", start),
                        text: text.clone(),
                    });
                }
                text.clear();
            };
            for (&slot, &byte) in slots.iter() {
                let printable = (0x20..=0x7E).contains(&byte) || byte == 0x09;
                let contiguous = prev
                    .map(|(bk, bo)| bk == slot.0 && bo + 1 == slot.1)
                    .unwrap_or(false);
                if printable && (contiguous || text.is_empty()) {
                    if text.is_empty() {
                        start_addr = *slot_addr.get(&slot).unwrap_or(&0);
                    }
                    text.push(byte as char);
                } else {
                    emit(&mut text, start_addr, out, seen);
                }
                prev = Some(slot);
            }
            emit(&mut text, start_addr, out, seen);
        }
        regs.clear();
        ptrs.clear();
        slots.clear();
        slot_addr.clear();
    }

    let mut header_idx = 0usize;
    let mut started = false;
    for ins in insns {
        let mut new_function = false;
        while header_idx < headers.len() && headers[header_idx].0 <= ins.address {
            if started {
                flush(
                    &mut regs,
                    &mut ptrs,
                    &mut slots,
                    &mut slot_addr,
                    &mut out,
                    &mut seen,
                );
                started = false;
            }
            new_function = true;
            header_idx += 1;
        }
        if new_function || !started {
            started = true;
        }
        let m = ins.mnemonic.to_lowercase();
        let op: String = ins
            .op_str
            .to_lowercase()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if op.is_empty() {
            continue;
        }
        let parts: Vec<&str> = op.split(',').collect();
        if m == "mov" || m == "movz" || m == "movw" || m == "movs" {
            let dst = norm_reg(parts.first().copied().unwrap_or(""));
            let src = parts.get(1).copied().unwrap_or("");
            if !dst.is_empty() {
                let starts_imm = src.starts_with('#')
                    || src.starts_with("0x")
                    || src
                        .chars()
                        .next()
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false);
                if starts_imm {
                    let shift = parse_shift(parts.get(2).copied().unwrap_or("")) as u32;
                    if let Some(imm) = parse_imm(src) {
                        let mask: u64 = if m == "movz" || m == "movw" {
                            0xFFFF
                        } else {
                            u64::MAX
                        };
                        let value = ((imm as u64) & mask).wrapping_shl(shift);
                        regs.insert(dst.clone(), value);
                        ptrs.remove(&dst);
                    }
                } else {
                    let s = norm_reg(src);
                    match regs.get(&s).copied() {
                        Some(v) => {
                            regs.insert(dst.clone(), v);
                        }
                        None => {
                            regs.remove(&dst);
                        }
                    }
                    match ptrs.get(&s).copied() {
                        Some(p) => {
                            ptrs.insert(dst.clone(), p);
                        }
                        None => {
                            ptrs.remove(&dst);
                        }
                    }
                    if s == "sp" || s == "r13" {
                        ptrs.insert(dst.clone(), (0, 0));
                        regs.remove(&dst);
                    }
                }
            }
        }
        if m == "movk" {
            let dst = norm_reg(parts.first().copied().unwrap_or(""));
            let imm = parse_imm(parts.get(1).copied().unwrap_or("")).unwrap_or(0) as u64;
            let shift = parse_shift(parts.get(2).copied().unwrap_or("")) as u32;
            if !dst.is_empty() {
                let old = regs.get(&dst).copied().unwrap_or(0);
                let mask = 0xFFFFu64 << shift;
                regs.insert(dst, (old & !mask) | ((imm & 0xFFFF) << shift));
            }
        }
        if m == "movt" {
            let dst = norm_reg(parts.first().copied().unwrap_or(""));
            let imm = parse_imm(parts.get(1).copied().unwrap_or("")).unwrap_or(0) as u64;
            let mut shift = parse_shift(parts.get(2).copied().unwrap_or("")) as u32;
            if shift == 0 {
                shift = 16;
            }
            if !dst.is_empty() {
                let old = regs.get(&dst).copied().unwrap_or(0);
                let mask = 0xFFFFu64 << shift;
                regs.insert(dst, (old & !mask) | ((imm & 0xFFFF) << shift));
            }
        }
        if m == "add" || m == "sub" || m == "adds" || m == "subs" {
            let dst = norm_reg(parts.first().copied().unwrap_or(""));
            let base = norm_reg(parts.get(1).copied().unwrap_or(""));
            if !dst.is_empty() {
                if let Some(imm) = parse_imm(parts.get(2).copied().unwrap_or("")) {
                    let sign = if m.starts_with("sub") { -1 } else { 1 };
                    let base_ptr = match base.as_str() {
                        "sp" | "r13" => Some((0, 0)),
                        "fp" | "x29" | "r11" => Some((1, 0)),
                        _ => ptrs.get(&base).copied(),
                    };
                    if let Some((bk, bo)) = base_ptr {
                        ptrs.insert(dst.clone(), (bk, bo + sign * imm));
                        regs.remove(&dst);
                    }
                }
            }
        }
        if m.starts_with("st") && !m.starts_with("stp") && !m.starts_with("stm") {
            let width: usize = if m.contains("strb") || m.contains("sturb") {
                1
            } else if m.contains("strh") || m.contains("sturh") {
                2
            } else if m.starts_with("str") || m.starts_with("stur") {
                let src = norm_reg(op.split(',').next().unwrap_or(""));
                if src.starts_with('x') {
                    8
                } else {
                    4
                }
            } else {
                0
            };
            if width > 0 {
                if let (Some(open), Some(close)) = (op.find('['), op.find(']')) {
                    if open > 0 && close > open {
                        let src = norm_reg(op[..open].trim_end_matches(','));
                        let addr = &op[open + 1..close];
                        let aparts: Vec<&str> = addr.split(',').collect();
                        let base = norm_reg(aparts.first().copied().unwrap_or(""));
                        let off = parse_imm(aparts.get(1).copied().unwrap_or("#0")).unwrap_or(0);
                        let base_ptr = match base.as_str() {
                            "sp" | "r13" => Some((0i64, 0i64)),
                            "fp" | "x29" | "r11" => Some((1i64, 0i64)),
                            _ => ptrs.get(&base).copied(),
                        };
                        if let (Some((bk, bo)), Some(&value)) = (base_ptr, regs.get(&src)) {
                            for b in 0..width {
                                let slot = (bk, bo + off + b as i64);
                                slots.insert(slot, ((value >> (8 * b)) & 0xFF) as u8);
                                slot_addr.insert(slot, ins.address);
                            }
                        }
                    }
                }
            }
        }
        if m == "mov" && op.contains('[') {
            let width: usize = if op.contains("byteptr") {
                1
            } else if op.contains("wordptr") && !op.contains("dword") && !op.contains("qword") {
                2
            } else if op.contains("dwordptr") {
                4
            } else if op.contains("qwordptr") {
                8
            } else {
                0
            };
            if width > 0 {
                if let Some(start) = op.find('[') {
                    if let Some(end_rel) = op[start..].find(']') {
                        let inside = &op[start + 1..start + end_rel];
                        let rest = &op[start + end_rel + 1..];
                        if let Some(imm_text) = rest.strip_prefix(',') {
                            if let Some(imm) = parse_imm(imm_text) {
                                let base = inside.trim_start_matches(|c: char| {
                                    c.is_alphabetic() && c != 'r' && c != 'e'
                                });
                                let base_name = if inside.starts_with("rsp")
                                    || inside.starts_with("esp")
                                {
                                    "rsp"
                                } else if inside.starts_with("rbp") || inside.starts_with("ebp") {
                                    "rbp"
                                } else {
                                    base
                                };
                                let sign = if inside.contains('-') { -1i64 } else { 1i64 };
                                let digits: String = inside
                                    .chars()
                                    .skip_while(|c| *c != '+' && *c != '-')
                                    .skip(1)
                                    .take_while(|c| c.is_ascii_hexdigit() || *c == 'x')
                                    .collect();
                                let off = parse_imm(&digits).unwrap_or(0);
                                let bk = if base_name == "rsp" { 0i64 } else { 1i64 };
                                for b in 0..width {
                                    let slot = (bk, sign * off + b as i64);
                                    slots.insert(slot, ((imm as u64 >> (8 * b)) & 0xFF) as u8);
                                    slot_addr.insert(slot, ins.address);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    flush(
        &mut regs,
        &mut ptrs,
        &mut slots,
        &mut slot_addr,
        &mut out,
        &mut seen,
    );
    out.sort_by_key(|s| s.address.clone());
    out
}

// ---------------------------------------------------------------------------
// Anti-debug / OLLVM pattern scan
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatternFinding {
    pub kind: String,
    pub title: String,
    pub detail: String,
    pub address: String,
    pub patchable: bool,
}

const ANTI_DEBUG_CALLS: &[&str] = &[
    "ptrace",
    "prctl",
    "syscall",
    "tgkill",
    "tkill",
    "kill",
    "raise",
    "abort",
    "sigaction",
    "signal",
    "waitpid",
    "fork",
    "vfork",
    "pthread_kill",
    "debugger",
    "frida",
    "xposed",
    "magisk",
    "isDebuggerConnected",
];

const ANTI_DEBUG_STRINGS: &[&str] = &[
    "tracerpid",
    "/proc/self/status",
    "/proc/self/maps",
    "frida",
    "xposed",
    "magisk",
    "ro.debuggable",
    "ro.secure",
    "isdebuggerconnected",
    "jdwp",
    "gdb",
];

fn scan_patterns(full: &FullListing, info: &ElfInfo, strings: &[SDataItem]) -> Vec<PatternFinding> {
    let mut out: Vec<PatternFinding> = Vec::new();
    let mut sym_by_addr: HashMap<u64, String> = HashMap::new();
    for s in &info.syms {
        if s.value != 0 {
            let name = s
                .demangled
                .clone()
                .filter(|d| !d.is_empty())
                .unwrap_or_else(|| s.sym.clone());
            sym_by_addr.insert(s.value, name);
        }
    }
    let mut insns: Vec<&CodeInsItem> = full.instructions.iter().collect();
    insns.sort_by_key(|i| i.address);
    let mut window: Vec<&CodeInsItem> = Vec::new();

    for (idx, &ins) in insns.iter().enumerate() {
        let m = ins.mnemonic.to_lowercase();
        let op = ins
            .display_op_str
            .clone()
            .unwrap_or_else(|| ins.op_str.clone());
        let op_lower = op.to_lowercase();
        let target_name = ins
            .target
            .and_then(|t| sym_by_addr.get(&t))
            .cloned()
            .unwrap_or_default();
        let resolved = format!("{} {}", op_lower, target_name.to_lowercase());

        if m.starts_with("bl") || m == "call" || m == "callq" {
            if let Some(hit) = ANTI_DEBUG_CALLS.iter().find(|k| resolved.contains(*k)) {
                out.push(PatternFinding {
                    kind: "Anti-debug call".into(),
                    title: format!("Call to {}", hit),
                    detail: format!("0x{:08X}  {} {}", ins.address, ins.mnemonic, op),
                    address: format!("0x{:08X}", ins.address),
                    patchable: true,
                });
            }
        }
        if m.starts_with("brk") || m == "bkpt" || m == "int3" || m == "ud2" {
            out.push(PatternFinding {
                kind: "Debug trap".into(),
                title: format!("Trap instruction ({})", ins.mnemonic),
                detail: format!("0x{:08X}  {} {}", ins.address, ins.mnemonic, op),
                address: format!("0x{:08X}", ins.address),
                patchable: true,
            });
        }
        if m == "svc" || m == "swi" || m == "syscall" || m == "sysenter" {
            let mut number: Option<i64> = None;
            for prev in window.iter().rev() {
                let pm = prev.mnemonic.to_lowercase();
                let pop: String = prev
                    .op_str
                    .to_lowercase()
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                if pm == "mov" || pm == "movz" || pm == "movw" {
                    let parts: Vec<&str> = pop.split(',').collect();
                    let dst = norm_reg(parts.first().copied().unwrap_or(""));
                    if matches!(dst.as_str(), "x8" | "rax" | "eax" | "r7" | "x16") {
                        number = parse_imm(parts.get(1).copied().unwrap_or(""));
                        break;
                    }
                }
            }
            if let Some(n) = number {
                if matches!(n, 26 | 101 | 117 | 129 | 130 | 131 | 134 | 135 | 200 | 224) {
                    out.push(PatternFinding {
                        kind: "Direct syscall".into(),
                        title: format!("Anti-debug syscall #{}", n),
                        detail: format!("0x{:08X}  {} {}", ins.address, ins.mnemonic, op),
                        address: format!("0x{:08X}", ins.address),
                        patchable: true,
                    });
                }
            }
        }
        if (m == "b" || m == "b.w" || m == "jmp") && ins.target.is_some() {
            let next = ins.address
                + if ins.bytes.is_empty() {
                    4
                } else {
                    ins.bytes.len() as u64
                };
            if ins.target == Some(next) {
                out.push(PatternFinding {
                    kind: "OLLVM pattern".into(),
                    title: "Dead branch to next instruction".into(),
                    detail: format!("0x{:08X}  {} {}", ins.address, ins.mnemonic, op),
                    address: format!("0x{:08X}", ins.address),
                    patchable: true,
                });
            }
        }
        let jmp_op = op_lower.trim();
        let is_indirect = (m == "br" && (op_lower.starts_with('x') || op_lower.starts_with('w')))
            || (m == "bx" && !op_lower.starts_with("lr"))
            || (m == "jmp"
                && jmp_op.len() >= 2
                && (jmp_op.starts_with('r') || jmp_op.starts_with("e"))
                && jmp_op.chars().all(|c| c.is_ascii_alphanumeric()));
        if is_indirect {
            out.push(PatternFinding {
                kind: "OLLVM pattern".into(),
                title: "Indirect branch (possible CFF dispatcher)".into(),
                detail: format!("0x{:08X}  {} {}", ins.address, ins.mnemonic, op),
                address: format!("0x{:08X}", ins.address),
                patchable: false,
            });
        }
        if m == "cmp" || m == "cmn" || m == "tst" {
            let compact: String = op_lower.chars().filter(|c| !c.is_whitespace()).collect();
            let parts: Vec<&str> = compact.split(',').collect();
            if parts.len() == 2 && parts[0] == parts[1] {
                if let Some(next) = insns.get(idx + 1) {
                    if next.mnemonic.to_lowercase().starts_with('b') {
                        out.push(PatternFinding {
                            kind: "OLLVM pattern".into(),
                            title: format!(
                                "Opaque predicate ({} {} + {})",
                                ins.mnemonic, op, next.mnemonic
                            ),
                            detail: format!("0x{:08X}  {} {}", ins.address, ins.mnemonic, op),
                            address: format!("0x{:08X}", next.address),
                            patchable: false,
                        });
                    }
                }
            }
        }
        window.push(ins);
        if window.len() > 8 {
            window.remove(0);
        }
    }

    for s in strings {
        let lower = s.string.to_lowercase();
        if let Some(hit) = ANTI_DEBUG_STRINGS.iter().find(|k| lower.contains(*k)) {
            out.push(PatternFinding {
                kind: "Anti-debug string".into(),
                title: format!("Marker \"{}\"", hit),
                detail: format!(
                    "0x{:08X}  {}",
                    s.vaddr,
                    s.string.chars().take(120).collect::<String>()
                ),
                address: format!("0x{:08X}", s.vaddr),
                patchable: false,
            });
        }
    }
    out.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.address.cmp(&b.address)));
    out.truncate(400);
    out
}

// ---------------------------------------------------------------------------
// Emulation-based decryptor attempts
// ---------------------------------------------------------------------------

fn emulation_candidates(full: &FullListing) -> Vec<(u64, String)> {
    let mut headers: Vec<(u64, String)> = full
        .headers
        .iter()
        .map(|h| (h.address, h.name.clone()))
        .collect();
    headers.sort_by_key(|h| h.0);
    let mut insns: Vec<&CodeInsItem> = full.instructions.iter().collect();
    insns.sort_by_key(|i| i.address);
    let mut out = Vec::new();
    for (idx, (addr, name)) in headers.iter().enumerate() {
        if out.len() >= 10 {
            break;
        }
        let next_addr = headers.get(idx + 1).map(|h| h.0).unwrap_or(u64::MAX);
        let body: Vec<&CodeInsItem> = insns
            .iter()
            .copied()
            .filter(|i| i.address >= *addr && i.address < next_addr)
            .collect();
        if body.is_empty() {
            continue;
        }
        let has_xor = body.iter().any(|i| {
            let m = i.mnemonic.to_lowercase();
            m.contains("eor") || m.starts_with("xor") || m == "pxor" || m == "veor"
        });
        let has_loop = body
            .iter()
            .any(|i| i.target.map(|t| t < i.address).unwrap_or(false));
        let lower = name.to_lowercase();
        let named = [
            "decrypt", "deobf", "unxor", "xor", "rc4", "decode", "obfusc",
        ]
        .iter()
        .any(|k| lower.contains(k));
        if named || (has_xor && has_loop) {
            out.push((*addr, name.clone()));
        }
    }
    out
}

fn emulation_inputs(strings: &[SDataItem]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in strings {
        let s = &item.string;
        if s.len() < 6 || s.len() > 64 || !looks_suspicious(s) {
            continue;
        }
        if seen.insert(s.clone()) {
            out.push(s.clone());
        }
        if out.len() >= 4 {
            break;
        }
    }
    out
}

fn emulate_decryptors(
    ctx: &ElfContext,
    full: &FullListing,
    strings: &[SDataItem],
) -> Vec<DecodedString> {
    let candidates = emulation_candidates(full);
    let inputs = emulation_inputs(strings);
    if candidates.is_empty() || inputs.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut attempts = 0usize;
    'outer: for (addr, _name) in candidates {
        for input in &inputs {
            if attempts >= 12 || out.len() >= 8 {
                break 'outer;
            }
            let bytes = input.as_bytes().to_vec();
            let options = crate::emulator::EmulationOptions {
                args: vec![bytes.len() as u64],
                input_buffer: Some(bytes.clone()),
                output_len: Some(bytes.len()),
                max_instructions: 200_000,
                timeout_ms: 1200,
                capture_writes: false,
                ..Default::default()
            };
            attempts += 1;
            let run = match crate::emulator::emulate_function(&ctx.raw[..], addr, &options) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let output = match run.output {
                Some(o) if !o.is_empty() => o,
                _ => continue,
            };
            if output == bytes || printable_ratio(&output) < 0.85 {
                continue;
            }
            let orig_score = printable_score(&bytes);
            if printable_score(&output) < orig_score + 0.2 {
                continue;
            }
            let text = render_text(&output);
            if text.chars().filter(|c| c.is_alphabetic()).count() < 2 {
                continue;
            }
            out.push(DecodedString {
                address: format!("0x{:08X}", addr),
                original: input.clone(),
                text,
                label: format!("Emulated 0x{:08X}", addr),
                source: "emulation".to_string(),
            });
        }
    }
    out
}

/// Rows of the listing one scan reads.
const SCAN_ROWS: usize = 120_000;

/// The `deobf_stack_strings` MCP tool: stack-built string candidates only.
pub fn stack_strings(ctx: &ElfContext) -> Result<Value, String> {
    let full = ctx.full_listing(None, SCAN_ROWS)?;
    let rows = scan_stack_strings(&full);
    Ok(json!({
        "count": rows.len(),
        "stack_strings": rows,
        "truncated": full.truncated,
    }))
}

/// The `deobf_scan` MCP tool: automatic scan of the open ELF file.
pub fn auto_scan(ctx: &ElfContext, with_emulation: bool) -> Result<Value, String> {
    let full = ctx.full_listing(None, SCAN_ROWS)?;
    let strings = ctx.extract_strings()?.data;
    let info = ctx.get_info()?;
    let decoded = auto_decode_strings(&strings);
    let decryptors: Vec<Value> = emulation_candidates(&full)
        .into_iter()
        .map(|(address, name)| json!({ "address": format!("0x{:08X}", address), "name": name }))
        .collect();
    let emulated = if with_emulation {
        emulate_decryptors(ctx, &full, &strings)
    } else {
        Vec::new()
    };
    let stack = scan_stack_strings(&full);
    let patterns = scan_patterns(&full, &info, &strings);
    Ok(json!({
        "decoded": decoded,
        "emulated": emulated,
        "decryptors": decryptors,
        "stack_strings": stack,
        "patterns": patterns,
        "summary": {
            "decoded": decoded.len(),
            "emulated": emulated.len(),
            "decryptors": decryptors.len(),
            "stack_strings": stack.len(),
            "patterns": patterns.len(),
        },
        "truncated": full.truncated,
    }))
}

// Keep `SymsDTO` referenced so a future type-level change in model.rs shows up
// here when the scanner starts filtering by symbol name.
#[allow(dead_code)]
fn _sym_used(_s: &SymsDTO) {}
