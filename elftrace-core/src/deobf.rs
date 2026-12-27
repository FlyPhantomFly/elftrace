//! Deobfuscation, for the app's toolkit and the `decode_string`, `deobf_scan`,
//! `deobf_stack_strings` and `deobf_patch` MCP tools: XOR/RC4/Base64/Hex
//! decoding, automatic decoding of suspicious strings, stack-string
//! reconstruction, anti-debug and obfuscation patterns, and decryptor runs
//! under the emulator.

use crate::elf_parser::ElfContext;
use crate::model::{CodeInsItem, SDataItem};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

// ---------------------------------------------------------------------------
// Basic codecs
// ---------------------------------------------------------------------------

/// The most `decode_string` takes.
const MAX_INPUT: usize = 64 * 1024;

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

fn encode_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut group = [0u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let value = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for index in 0..4 {
            if index <= chunk.len() {
                out.push(ALPHABET[(value >> (18 - 6 * index) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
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

fn letter_score(byte: u8) -> f32 {
    match byte {
        b'a'..=b'z' => 2.2,
        b'A'..=b'Z' => 1.9,
        b' ' => 2.0,
        b'0'..=b'9' => 1.4,
        0x21..=0x7E => 1.0,
        b'\n' | b'\t' => 0.3,
        _ => -4.0,
    }
}

/// How much like English text `bytes` reads.
pub fn printable_score(bytes: &[u8]) -> f32 {
    if bytes.is_empty() {
        return 0.0;
    }
    let limit = bytes.len().min(4096);
    bytes[..limit].iter().map(|&b| letter_score(b)).sum::<f32>() / limit as f32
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

fn hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn xor_repeating(bytes: &[u8], key: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .zip(key.iter().cycle())
        .map(|(b, k)| b ^ k)
        .collect()
}

/// `key` is not empty: `parse_key` refuses an empty one.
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
        out.push(b ^ s[(s[i] as usize + s[j] as usize) & 0xFF]);
    }
    out
}

/// A key as typed: `hex:..` or `0x..` for bytes, anything else as its text.
fn parse_key(text: &str) -> Result<Vec<u8>, String> {
    let trimmed = text.trim();
    if let Some(rest) = trimmed
        .strip_prefix("hex:")
        .or_else(|| trimmed.strip_prefix("HEX:"))
    {
        return parse_hex_bytes(rest).ok_or_else(|| "the key is not valid hex".to_string());
    }
    if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
        if let Some(bytes) = parse_hex_bytes(trimmed) {
            return Ok(bytes);
        }
    }
    if trimmed.is_empty() {
        return Err("the key is empty".to_string());
    }
    Ok(trimmed.as_bytes().to_vec())
}

fn brute_single(bytes: &[u8]) -> Vec<(u8, f32, Vec<u8>)> {
    let sample = &bytes[..bytes.len().min(4096)];
    let mut scored: Vec<(u8, f32)> = (1..=255u8)
        .map(|key| {
            let score = sample.iter().map(|&b| letter_score(b ^ key)).sum::<f32>();
            (key, score / sample.len().max(1) as f32)
        })
        .collect();
    scored.sort_by(|a, b| b.1.total_cmp(&a.1));
    scored.truncate(15);
    scored
        .into_iter()
        .map(|(key, score)| (key, score, xor_repeating(bytes, &[key])))
        .collect()
}

fn brute_two(bytes: &[u8]) -> Vec<(u8, u8, f32, Vec<u8>)> {
    let sample = &bytes[..bytes.len().min(256)];
    let mut scored: Vec<(u8, u8, f32)> = Vec::with_capacity(65536);
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            let score = sample
                .iter()
                .enumerate()
                .map(|(i, &byte)| letter_score(byte ^ if i & 1 == 0 { a } else { b }))
                .sum::<f32>();
            scored.push((a, b, score / sample.len().max(1) as f32));
        }
    }
    scored.sort_by(|x, y| y.2.total_cmp(&x.2));
    scored.truncate(10);
    scored
        .into_iter()
        .map(|(a, b, score)| (a, b, score, xor_repeating(bytes, &[a, b])))
        .collect()
}

fn xor_label(key: u8) -> String {
    if (0x20..=0x7E).contains(&key) {
        format!("0x{key:02x} '{}'", key as char)
    } else {
        format!("0x{key:02x}")
    }
}

/// Decode text, hex or base64 the user gave: `{results:[{label,text}], status}`.
/// `mode` is `auto`/`xor`, `rc4`, `base64` or `hex`.
pub fn decode_tool(args: &Value) -> Result<Value, String> {
    let input = args
        .get("input")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing 'input' string".to_string())?;
    if input.len() > MAX_INPUT {
        return Err(format!("the input is over {} KB", MAX_INPUT / 1024));
    }
    let mode = args
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("auto")
        .to_lowercase();
    if !matches!(mode.as_str(), "auto" | "xor" | "rc4" | "base64" | "hex") {
        return Err("mode is auto, xor, rc4, base64 or hex".to_string());
    }
    let key_text = args.get("key").and_then(Value::as_str).unwrap_or("").trim();
    let hex_input = args.get("hex").and_then(Value::as_bool).unwrap_or(false)
        || args
            .get("input_format")
            .and_then(Value::as_str)
            .is_some_and(|f| f.eq_ignore_ascii_case("hex"));
    let brute_two_flag = args
        .get("brute_two")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let trimmed = input.trim();
    let mut read_as = "";
    let bytes: Vec<u8> = if hex_input || mode == "hex" {
        read_as = " (input read as hex)";
        parse_hex_bytes(trimmed).ok_or_else(|| "invalid hex input".to_string())?
    } else if mode == "base64" {
        decode_base64(trimmed).ok_or_else(|| "invalid base64 input".to_string())?
    } else {
        // Guess: separated or 0x hex, bare hex, base64, else the text itself.
        let marked = trimmed.contains([' ', ',', ':'])
            || trimmed.starts_with("0x")
            || trimmed.starts_with("0X");
        if let Some(bytes) = parse_hex_bytes(trimmed).filter(|_| marked || looks_hex(trimmed)) {
            read_as = " (input read as hex)";
            bytes
        } else if let Some(bytes) = decode_base64(trimmed).filter(|_| looks_base64(trimmed)) {
            read_as = " (input read as base64)";
            bytes
        } else {
            trimmed.as_bytes().to_vec()
        }
    };
    if bytes.is_empty() {
        return Err("empty input".to_string());
    }

    let mut results: Vec<Value> = Vec::new();
    let mut result = |label: String, text: String| {
        results.push(json!({"label": label, "text": text}));
    };
    // Text read as hex or base64 may need no key at all, and key 0 is not among
    // the XOR guesses: give the plain decoding first.
    if !read_as.is_empty() && matches!(mode.as_str(), "auto" | "xor") && key_text.is_empty() {
        result(
            format!("No key{read_as} ({} bytes)", bytes.len()),
            render_text(&bytes),
        );
    }
    let status = match mode.as_str() {
        "base64" => {
            result(
                format!("Base64 decoded ({} bytes)", bytes.len()),
                render_text(&bytes),
            );
            result("Hex".to_string(), hex_bytes(&bytes));
            format!("Decoded {} bytes", bytes.len())
        }
        "hex" => {
            result(
                format!("Hex decoded ({} bytes)", bytes.len()),
                render_text(&bytes),
            );
            result("Base64".to_string(), encode_base64(&bytes));
            format!("Decoded {} bytes", bytes.len())
        }
        "rc4" => {
            if key_text.is_empty() {
                return Err("RC4 needs a key (text, or hex:..)".to_string());
            }
            let key = parse_key(key_text)?;
            let out = rc4(&bytes, &key);
            result(
                format!("RC4 key {} ({} bytes)", hex_bytes(&key), out.len()),
                render_text(&out),
            );
            result("Hex".to_string(), hex_bytes(&out));
            format!("RC4 decrypted {} bytes{read_as}", out.len())
        }
        _ if !key_text.is_empty() => {
            let key = parse_key(key_text)?;
            result(
                format!("XOR key {}", hex_bytes(&key)),
                render_text(&xor_repeating(&bytes, &key)),
            );
            format!("XOR with {}-byte key{read_as}", key.len())
        }
        _ if brute_two_flag => {
            if bytes.len() > 2048 {
                return Err("2-byte brute force takes at most 2048 bytes".to_string());
            }
            for (a, b, score, out) in brute_two(&bytes) {
                result(
                    format!("XOR 2-byte key {a:02x} {b:02x}  (score {score:.2})"),
                    render_text(&out),
                );
            }
            format!("Brute forced 65536 2-byte XOR keys{read_as}")
        }
        _ => {
            for (key, score, out) in brute_single(&bytes) {
                result(
                    format!("XOR {}  (score {score:.2})", xor_label(key)),
                    render_text(&out),
                );
            }
            format!("Brute forced 255 single-byte XOR keys{read_as}")
        }
    };
    Ok(json!({"results": results, "status": status}))
}

// ---------------------------------------------------------------------------
// The scan's findings
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct Decoded {
    pub address: u64,
    pub original: String,
    pub text: String,
    pub label: String,
    /// `strings` for a string of the file, `emulation` for a decryptor's output.
    pub source: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct StackString {
    pub address: u64,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub kind: &'static str,
    pub title: String,
    pub detail: String,
    pub address: u64,
    /// The instruction can be replaced by a NOP.
    pub patchable: bool,
    /// Skipping it does not change what the program does apart from the check:
    /// what automatic patching may do.
    pub safe: bool,
}

/// A function that looks like it decrypts a buffer.
#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub address: u64,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Report {
    pub decoded: Vec<Decoded>,
    pub emulated: Vec<Decoded>,
    pub stack_strings: Vec<StackString>,
    pub patterns: Vec<Finding>,
    pub decryptors: Vec<Candidate>,
    /// Ciphertext-looking strings of the file, to give a decryptor.
    pub decryptor_inputs: Vec<String>,
    /// The code was longer than one scan reads.
    pub truncated: bool,
}

// ---------------------------------------------------------------------------
// Instruction helpers
// ---------------------------------------------------------------------------

/// ARM's condition suffixes.
const CONDITIONS: [&str; 14] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
];

/// A call: `bl`/`blx`/`call`, or ARM's conditional `bleq`/`blxne`. `blt` and
/// `ble` are branches.
fn is_call(mnemonic: &str) -> bool {
    let bare = mnemonic.trim_end_matches(".w");
    matches!(bare, "bl" | "blx" | "call")
        || ["bl", "blx"].iter().any(|call| {
            bare.strip_prefix(call)
                .is_some_and(|condition| CONDITIONS.contains(&condition))
        })
}

fn compact(operands: &str) -> String {
    operands
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

fn parse_imm(raw: &str) -> Option<i64> {
    let t = raw.trim().to_lowercase();
    let t = t.trim_start_matches('#');
    let (neg, t) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let value = if let Some(hex) = t.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()? as i64
    } else if let Some(bin) = t.strip_prefix("0b") {
        i64::from_str_radix(bin, 2).ok()?
    } else {
        t.parse::<i64>().ok()?
    };
    Some(if neg { value.wrapping_neg() } else { value })
}

fn parse_shift(text: &str) -> u32 {
    text.find("lsl")
        .map(|at| {
            text[at + 3..]
                .chars()
                .filter(char::is_ascii_digit)
                .collect::<String>()
        })
        .and_then(|digits| digits.parse().ok())
        .filter(|&shift| shift < 64)
        .unwrap_or(0)
}

/// One name per register: `w8` is `x8`, `eax` is `rax`.
fn register(raw: &str) -> String {
    let name = raw.trim();
    if let Some(number) = name.strip_prefix('w') {
        if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) {
            return format!("x{number}");
        }
    }
    if matches!(
        name,
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp"
    ) {
        return format!("r{}", &name[1..]);
    }
    name.to_string()
}

// ---------------------------------------------------------------------------
// Stack strings (mov/movk + str, x86 mov [rsp/rbp], imm or register)
// ---------------------------------------------------------------------------

/// The base a stack address is counted from: the stack or the frame pointer.
const SP: i64 = 0;
const FP: i64 = 1;

#[derive(Default)]
struct Frame {
    regs: HashMap<String, u64>,
    pointers: HashMap<String, (i64, i64)>,
    slots: BTreeMap<(i64, i64), (u8, u64)>,
}

impl Frame {
    fn base_of(&self, name: &str) -> Option<(i64, i64)> {
        match name {
            "sp" | "r13" | "rsp" => Some((SP, 0)),
            "fp" | "x29" | "r11" | "rbp" => Some((FP, 0)),
            _ => self.pointers.get(name).copied(),
        }
    }

    fn forget(&mut self, name: &str) {
        self.regs.remove(name);
        self.pointers.remove(name);
    }

    /// `[base]`, `[base, #off]` or `[base+off]` as a stack address.
    fn stack_address(&self, inside: &str) -> Option<(i64, i64)> {
        let split = inside.find([',', '+', '-']).unwrap_or(inside.len());
        let base = self.base_of(&register(&inside[..split]))?;
        let rest = inside[split..].trim_start_matches(',');
        let offset = if rest.is_empty() { 0 } else { parse_imm(rest)? };
        Some((base.0, base.1.wrapping_add(offset)))
    }

    fn store(&mut self, address: (i64, i64), value: u64, width: usize, at: u64) {
        for index in 0..width.min(8) {
            let slot = (address.0, address.1.wrapping_add(index as i64));
            self.slots.insert(slot, ((value >> (8 * index)) as u8, at));
        }
    }

    fn step(&mut self, ins: &CodeInsItem) {
        let m = ins.mnemonic.to_lowercase();
        if is_call(&m) {
            // The callee may use any of them.
            self.regs.clear();
            return;
        }
        let op = compact(&ins.op_str);
        if op.is_empty() {
            return;
        }
        let parts: Vec<&str> = op.split(',').collect();
        let part = |index: usize| parts.get(index).copied().unwrap_or("");
        let destination = register(part(0));
        match m.as_str() {
            "mov" | "movz" | "movw" | "movs" | "movabs" if !op.contains('[') => {
                self.set(
                    &destination,
                    part(1),
                    part(2),
                    matches!(m.as_str(), "movz" | "movw"),
                );
            }
            "movk" | "movt" => {
                let imm = parse_imm(part(1)).unwrap_or(0) as u64;
                let shift = match parse_shift(part(2)) {
                    0 if m == "movt" => 16,
                    shift => shift,
                };
                let old = self.regs.get(&destination).copied().unwrap_or(0);
                let mask = 0xFFFFu64.wrapping_shl(shift);
                self.regs.insert(
                    destination,
                    (old & !mask) | (imm & 0xFFFF).wrapping_shl(shift),
                );
            }
            "add" | "sub" | "adds" | "subs" => {
                match (self.base_of(&register(part(1))), parse_imm(part(2))) {
                    (Some((base, offset)), Some(imm)) => {
                        let imm = if m.starts_with("sub") {
                            imm.wrapping_neg()
                        } else {
                            imm
                        };
                        self.regs.remove(&destination);
                        self.pointers
                            .insert(destination, (base, offset.wrapping_add(imm)));
                    }
                    _ => self.forget(&destination),
                }
            }
            "lea" => {
                let address = op
                    .split_once('[')
                    .and_then(|(_, rest)| rest.split_once(']'))
                    .and_then(|(inside, _)| self.stack_address(inside));
                self.forget(&destination);
                if let Some(address) = address {
                    self.pointers.insert(destination, address);
                }
            }
            "mov" => self.x86_move(&op, ins.address),
            _ if m.starts_with("st") => {
                if !m.starts_with("stm") {
                    self.arm_store(&m, &op, ins.address);
                }
            }
            // These only read their first operand.
            "cmp" | "cmn" | "tst" | "teq" | "test" | "push" | "cbz" | "cbnz" | "tbz" | "tbnz" => {}
            _ => {
                self.forget(&destination);
                if m.starts_with("ldp") || m.starts_with("ldrd") {
                    self.forget(&register(part(1)));
                }
            }
        }
    }

    /// `mov reg, imm` or `mov reg, reg`.
    fn set(&mut self, destination: &str, source: &str, shift: &str, halfword: bool) {
        if source.starts_with(['#', '-']) || source.starts_with(|c: char| c.is_ascii_digit()) {
            self.forget(destination);
            if let Some(imm) = parse_imm(source) {
                let mask = if halfword { 0xFFFF } else { u64::MAX };
                let value = (imm as u64 & mask).wrapping_shl(parse_shift(shift));
                self.regs.insert(destination.to_string(), value);
            }
        } else {
            let source = register(source);
            let value = self.regs.get(&source).copied();
            let pointer = self.base_of(&source);
            self.forget(destination);
            if let Some(value) = value {
                self.regs.insert(destination.to_string(), value);
            }
            if let Some(pointer) = pointer {
                self.pointers.insert(destination.to_string(), pointer);
            }
        }
    }

    /// `str`/`strb`/`strh`/`stur`/`stp` with a base register and offset.
    fn arm_store(&mut self, m: &str, op: &str, at: u64) {
        let (Some(open), Some(close)) = (op.find('['), op.find(']')) else {
            return;
        };
        if open == 0 || close < open {
            return;
        }
        let Some(mut address) = self.stack_address(&op[open + 1..close]) else {
            return;
        };
        for source in op[..open].trim_end_matches(',').split(',') {
            let width = if m.ends_with("rb") {
                1
            } else if m.ends_with("rh") {
                2
            } else if source.starts_with('x') {
                8
            } else {
                4
            };
            let value = if matches!(source, "xzr" | "wzr") {
                Some(0)
            } else {
                self.regs.get(&register(source)).copied()
            };
            if let Some(value) = value {
                self.store(address, value, width, at);
            }
            address.1 = address.1.wrapping_add(width as i64);
        }
    }

    /// x86 `mov` with memory: a store of an immediate or a register to the
    /// stack, or a load, which changes the register.
    fn x86_move(&mut self, op: &str, at: u64) {
        let width = if op.starts_with("byteptr") {
            1
        } else if op.starts_with("wordptr") {
            2
        } else if op.starts_with("dwordptr") {
            4
        } else if op.starts_with("qwordptr") {
            8
        } else {
            if let Some((destination, _)) = op.split_once(',') {
                self.forget(&register(destination));
            }
            return;
        };
        let (Some(open), Some(close)) = (op.find('['), op.find(']')) else {
            return;
        };
        if close < open {
            return;
        }
        let Some(address) = self.stack_address(&op[open + 1..close]) else {
            return;
        };
        let Some(source) = op[close + 1..].strip_prefix(',') else {
            return;
        };
        let value = parse_imm(source)
            .map(|imm| imm as u64)
            .or_else(|| self.regs.get(&register(source)).copied());
        if let Some(value) = value {
            self.store(address, value, width, at);
        }
    }

    /// The printable runs of four or more bytes written next to each other.
    fn strings(self, seen: &mut HashSet<String>, out: &mut Vec<StackString>) {
        let mut text = String::new();
        let mut start = 0u64;
        let mut previous: Option<(i64, i64)> = None;
        let mut emit = |text: &mut String, address: u64| {
            if text.len() >= 4 && out.len() < 300 && seen.insert(text.clone()) {
                out.push(StackString {
                    address,
                    text: text.clone(),
                });
            }
            text.clear();
        };
        for (slot, (byte, at)) in self.slots {
            let contiguous = previous == Some((slot.0, slot.1.wrapping_sub(1)));
            if !contiguous {
                emit(&mut text, start);
            }
            if (0x20..=0x7E).contains(&byte) || byte == b'\t' {
                if text.is_empty() {
                    start = at;
                }
                text.push(byte as char);
            } else {
                emit(&mut text, start);
            }
            previous = Some(slot);
        }
        emit(&mut text, start);
    }
}

// ---------------------------------------------------------------------------
// Anti-debug and obfuscation patterns
// ---------------------------------------------------------------------------

/// Imports whose call is worth a look, by their exact name.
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
];

/// Words that mark a function of the library's own, anywhere in its name.
const ANTI_DEBUG_WORDS: &[&str] = &["debugger", "frida", "xposed", "magisk"];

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

/// Findings listed at most of one kind.
const PER_KIND: usize = 150;

/// What a call to `name` is, if it is one worth listing.
fn anti_debug_name(name: &str) -> Option<String> {
    let bare = name
        .split('@')
        .next()
        .unwrap_or(name)
        .trim_start_matches('_');
    if ANTI_DEBUG_CALLS.contains(&bare) {
        return Some(bare.to_string());
    }
    let lower = bare.to_lowercase();
    ANTI_DEBUG_WORDS
        .iter()
        .any(|word| lower.contains(word))
        .then(|| bare.to_string())
}

/// The anti-debug system calls by number, which differs per architecture.
fn syscall_name(e_machine: u32, number: i64) -> Option<&'static str> {
    let table: &[(i64, &'static str)] = match e_machine {
        183 => &[
            (117, "ptrace"),
            (129, "kill"),
            (130, "tkill"),
            (131, "tgkill"),
            (134, "rt_sigaction"),
            (167, "prctl"),
        ],
        40 | 3 => &[
            (26, "ptrace"),
            (37, "kill"),
            (172, "prctl"),
            (174, "rt_sigaction"),
            (238, "tkill"),
            (if e_machine == 40 { 268 } else { 270 }, "tgkill"),
        ],
        62 => &[
            (13, "rt_sigaction"),
            (62, "kill"),
            (101, "ptrace"),
            (157, "prctl"),
            (200, "tkill"),
            (234, "tgkill"),
        ],
        _ => &[],
    };
    table
        .iter()
        .find(|(known, _)| *known == number)
        .map(|(_, name)| *name)
}

fn detail(ins: &CodeInsItem) -> String {
    let operands = ins.display_op_str.as_deref().unwrap_or(&ins.op_str);
    format!("0x{:08X}  {} {}", ins.address, ins.mnemonic, operands)
}

fn is_conditional_branch(e_machine: u32, mnemonic: &str) -> bool {
    match e_machine {
        183 => mnemonic.starts_with("b."),
        40 => mnemonic
            .trim_end_matches(".w")
            .strip_prefix('b')
            .is_some_and(|condition| CONDITIONS.contains(&condition)),
        _ => mnemonic.starts_with('j') && mnemonic != "jmp",
    }
}

/// The patterns of one function's instructions.
fn patterns_of(
    e_machine: u32,
    insns: &[CodeInsItem],
    name_of: &dyn Fn(u64) -> Option<String>,
    starts: &BTreeSet<u64>,
    out: &mut Vec<Finding>,
) {
    let is_int3 = |i: usize| insns.get(i).is_some_and(|ins| ins.mnemonic == "int3");
    for (index, ins) in insns.iter().enumerate() {
        // The stubs jump through a register: the loader's work, not a finding.
        if ins
            .section
            .as_deref()
            .is_some_and(|s| s.starts_with(".plt"))
        {
            continue;
        }
        let m = ins.mnemonic.to_lowercase();
        let operands = ins.op_str.to_lowercase();
        let mut found = |kind, title: String, patchable, safe| {
            out.push(Finding {
                kind,
                title,
                detail: detail(ins),
                address: ins.address,
                patchable,
                safe,
            });
        };
        let call = is_call(&m);
        let jump = matches!(m.as_str(), "b" | "b.w" | "jmp");
        if call || jump {
            let callee = ins
                .target
                .filter(|target| call || starts.contains(target))
                .and_then(name_of);
            if let Some(callee) = callee.as_deref().and_then(anti_debug_name) {
                // A tail jump's NOP would fall into the next function.
                let safe = callee == "ptrace" && call;
                found("Anti-debug call", format!("Call to {callee}"), call, safe);
            }
        }
        let trap = m.starts_with("brk")
            || m == "bkpt"
            // Thumb and ARM `__builtin_trap`. On AArch64 `udf #0` is padding.
            || (e_machine == 40 && matches!(m.as_str(), "udf" | "trap"))
            || m == "ud2"
            // Single `int3`: compilers pad between functions with runs of it.
            || (m == "int3"
                && !(index > 0 && is_int3(index - 1))
                && !is_int3(index + 1)
                && index + 1 < insns.len());
        if trap {
            found("Debug trap", format!("Trap instruction ({m})"), true, false);
        }
        if matches!(m.as_str(), "svc" | "swi" | "syscall" | "sysenter")
            || (m == "int" && operands == "0x80")
        {
            let number = insns[index.saturating_sub(8)..index]
                .iter()
                .rev()
                .find_map(|previous| {
                    let text = compact(&previous.op_str);
                    let (destination, value) = text.split_once(',')?;
                    let holds_number = match e_machine {
                        183 => matches!(destination, "x8" | "w8"),
                        40 => destination == "r7",
                        _ => matches!(destination, "eax" | "rax"),
                    };
                    (holds_number && previous.mnemonic.starts_with("mov")).then(|| parse_imm(value))
                });
            if let Some(name) = number.flatten().and_then(|n| syscall_name(e_machine, n)) {
                let safe = name == "ptrace";
                found(
                    "Direct syscall",
                    format!("Direct {name} system call"),
                    true,
                    safe,
                );
            }
        }
        if jump && ins.target == Some(ins.address + ins.bytes.len().max(2) as u64) {
            found(
                "Obfuscation",
                "Jump to the next instruction".to_string(),
                true,
                true,
            );
        }
        let indirect = match e_machine {
            183 => m == "br",
            40 => m == "bx" && !operands.starts_with("lr"),
            _ => m == "jmp" && ins.target.is_none() && !operands.contains('['),
        };
        if indirect {
            found(
                "Obfuscation",
                "Indirect branch (possible flattened control flow)".to_string(),
                false,
                false,
            );
        }
        if m == "cmp" {
            if let Some((a, b)) = operands.split_once(',') {
                let next = insns.get(index + 1);
                if a.trim() == b.trim()
                    && next.is_some_and(|n| is_conditional_branch(e_machine, &n.mnemonic))
                {
                    found(
                        "Obfuscation",
                        "Comparison of a register with itself before a branch".to_string(),
                        false,
                        false,
                    );
                }
            }
        }
    }
}

fn marker_strings(strings: &[SDataItem], out: &mut Vec<Finding>) {
    for item in strings {
        let lower = item.string.to_lowercase();
        if let Some(marker) = ANTI_DEBUG_STRINGS.iter().find(|k| lower.contains(*k)) {
            out.push(Finding {
                kind: "Anti-debug string",
                title: format!("Marker \"{marker}\""),
                detail: format!(
                    "0x{:08X}  {}",
                    item.vaddr,
                    item.string.chars().take(120).collect::<String>()
                ),
                address: item.vaddr,
                patchable: false,
                safe: false,
            });
        }
    }
}

// ---------------------------------------------------------------------------
// One pass over the code
// ---------------------------------------------------------------------------

/// Instructions one scan reads at most.
const MAX_INSTRUCTIONS: usize = 1_500_000;
/// A function longer than this is looked at in parts.
const MAX_FUNCTION: usize = 20_000;
const MAX_CANDIDATES: usize = 10;

#[derive(Default)]
struct CodeFacts {
    stack_strings: Vec<StackString>,
    patterns: Vec<Finding>,
    decryptors: Vec<Candidate>,
    /// Bytes the code XORs with: likely string keys.
    xor_keys: Vec<u8>,
    truncated: bool,
}

/// Read every function of the image once, in address order.
fn read_code(ctx: &ElfContext) -> Result<CodeFacts, String> {
    let e_machine = ctx.get_info()?.e_machine;
    let starts = ctx.code_functions();
    let stubs: HashMap<u64, &str> = ctx.plt_stubs().collect();
    let name_of = |address: u64| ctx.code_name(&stubs, address);
    let mut facts = CodeFacts::default();
    let mut seen_stack = HashSet::new();
    let mut body: Vec<CodeInsItem> = Vec::new();
    let mut read = 0usize;

    let mut finish = |body: &mut Vec<CodeInsItem>, facts: &mut CodeFacts| {
        let Some(address) = body.first().map(|ins| ins.address) else {
            return;
        };
        let mut frame = Frame::default();
        let mut has_xor = false;
        let mut has_loop = false;
        for ins in body.iter() {
            let m = ins.mnemonic.to_lowercase();
            if m.starts_with("eor") || m.starts_with("xor") || matches!(m.as_str(), "pxor" | "veor")
            {
                let op = compact(&ins.op_str);
                let target = op.split(',').next().unwrap_or("");
                let last = op.rsplit(',').next().unwrap_or("");
                // `xor eax, eax` clears a register: no decryption.
                if last != target {
                    has_xor = true;
                    // The key is in the instruction, or in a register the
                    // function loaded it into before the loop.
                    let value = parse_imm(last)
                        .map(|imm| imm as u64)
                        .or_else(|| frame.regs.get(&register(last)).copied());
                    if let Some(key) = value.and_then(|v| u8::try_from(v).ok()) {
                        if key != 0 && facts.xor_keys.len() < 32 && !facts.xor_keys.contains(&key) {
                            facts.xor_keys.push(key);
                        }
                    }
                }
            }
            frame.step(ins);
            has_loop |= !is_call(&m) && ins.target.is_some_and(|t| t >= address && t < ins.address);
        }
        frame.strings(&mut seen_stack, &mut facts.stack_strings);
        patterns_of(e_machine, body, &name_of, &starts, &mut facts.patterns);

        if facts.decryptors.len() < MAX_CANDIDATES && starts.contains(&address) {
            let name = name_of(address).unwrap_or_else(|| format!("sub_{address:08X}"));
            let lower = name.to_lowercase();
            let named = [
                "decrypt", "deobf", "unxor", "xor", "rc4", "decode", "obfusc",
            ]
            .iter()
            .any(|word| lower.contains(word));
            if !name.ends_with("@plt") && (named || (has_xor && has_loop)) {
                facts.decryptors.push(Candidate { address, name });
            }
        }
        body.clear();
    };

    ctx.decode_code(0, &starts, &mut |ins, _| {
        if starts.contains(&ins.address) || body.len() >= MAX_FUNCTION {
            finish(&mut body, &mut facts);
        }
        read += 1;
        if read > MAX_INSTRUCTIONS {
            facts.truncated = true;
            return false;
        }
        body.push(ins);
        true
    })?;
    finish(&mut body, &mut facts);
    Ok(facts)
}

// ---------------------------------------------------------------------------
// Automatic string decode
// ---------------------------------------------------------------------------

fn auto_decode_strings(strings: &[SDataItem], code_keys: &[u8]) -> Vec<Decoded> {
    let mut out: Vec<Decoded> = Vec::new();
    let mut seen: HashSet<(u64, String)> = HashSet::new();
    let mut examined = 0usize;
    for item in strings {
        if out.len() >= 150 || examined >= 6000 {
            break;
        }
        let original = item.string.as_str();
        if original.len() < 5 || original.len() > 200 {
            continue;
        }
        examined += 1;
        let bytes = original.as_bytes();
        let original_score = printable_score(bytes);
        let mut keep = |decoded: &[u8], label: String| {
            let text = render_text(decoded);
            if text != original && seen.insert((item.vaddr, text.clone())) {
                out.push(Decoded {
                    address: item.vaddr,
                    original: original.to_string(),
                    text,
                    label,
                    source: "strings",
                });
                true
            } else {
                false
            }
        };
        if looks_base64(original) {
            if let Some(decoded) = decode_base64(original.trim()).filter(|d| decent_text(d)) {
                keep(&decoded, "Base64".to_string());
            }
        }
        if looks_hex(original) {
            if let Some(decoded) = parse_hex_bytes(original.trim()).filter(|d| decent_text(d)) {
                keep(&decoded, "Hex".to_string());
            }
        }
        let better = |decoded: &[u8], margin: f32| {
            let score = printable_score(decoded);
            score >= 1.55 && score >= original_score + margin && decent_text(decoded)
        };
        let suspicious = looks_suspicious(original);
        if suspicious || original.len() <= 120 {
            let by_key = code_keys.iter().any(|&key| {
                let decoded = xor_repeating(bytes, &[key]);
                better(&decoded, 0.6) && keep(&decoded, format!("XOR code key 0x{key:02x}"))
            });
            if by_key {
                continue;
            }
        }
        if suspicious || (original.len() <= 40 && !original.contains(' ')) {
            if let Some((key, _, best)) = brute_single(bytes).into_iter().next() {
                if better(&best, 0.7) {
                    keep(&best, format!("XOR {}", xor_label(key)));
                }
            }
        }
    }
    out.sort_by_key(|d| d.address);
    out
}

// ---------------------------------------------------------------------------
// Emulation-based decryptor attempts
// ---------------------------------------------------------------------------

fn emulation_inputs(strings: &[SDataItem]) -> Vec<String> {
    let mut seen = HashSet::new();
    strings
        .iter()
        .map(|item| item.string.as_str())
        .filter(|s| (6..=64).contains(&s.len()) && looks_suspicious(s))
        .filter(|s| seen.insert(*s))
        .take(4)
        .map(str::to_string)
        .collect()
}

fn emulate_decryptors(
    ctx: &ElfContext,
    candidates: &[Candidate],
    inputs: &[String],
) -> Result<Vec<Decoded>, String> {
    let mut out = Vec::new();
    let mut attempts = 0usize;
    'outer: for candidate in candidates {
        for input in inputs {
            if attempts >= 12 || out.len() >= 8 {
                break 'outer;
            }
            crate::request::check()?;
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
            let Ok(run) = crate::emulator::emulate_function(&ctx.raw, candidate.address, &options)
            else {
                continue;
            };
            let Some(output) = run.output else {
                continue;
            };
            if output == bytes
                || printable_ratio(&output) < 0.85
                || printable_score(&output) < printable_score(&bytes) + 0.2
            {
                continue;
            }
            let text = render_text(&output);
            if text.chars().filter(|c| c.is_alphabetic()).count() < 2 {
                continue;
            }
            out.push(Decoded {
                address: candidate.address,
                original: input.clone(),
                text,
                label: format!("Emulated {}", candidate.name),
                source: "emulation",
            });
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// The scans
// ---------------------------------------------------------------------------

/// The `deobf_stack_strings` MCP tool: the stack-built strings, and whether the
/// code was longer than one scan reads.
pub fn stack_strings(ctx: &ElfContext) -> Result<(Vec<StackString>, bool), String> {
    let facts = read_code(ctx)?;
    Ok((facts.stack_strings, facts.truncated))
}

/// The automatic scan of the open library. With `emulate`, detected decryptors
/// are run on the file's ciphertext-looking strings.
pub fn auto_scan(ctx: &ElfContext, emulate: bool) -> Result<Report, String> {
    let strings = ctx.extract_strings()?.data;
    let mut facts = read_code(ctx)?;
    crate::request::check()?;
    let decoded = auto_decode_strings(&strings, &facts.xor_keys);
    crate::request::check()?;
    marker_strings(&strings, &mut facts.patterns);
    facts
        .patterns
        .sort_by(|a, b| a.kind.cmp(b.kind).then(a.address.cmp(&b.address)));
    let mut per_kind: HashMap<&str, usize> = HashMap::new();
    facts.patterns.retain(|finding| {
        let count = per_kind.entry(finding.kind).or_default();
        *count += 1;
        *count <= PER_KIND
    });
    let inputs = emulation_inputs(&strings);
    let emulated = if emulate {
        emulate_decryptors(ctx, &facts.decryptors, &inputs)?
    } else {
        Vec::new()
    };
    Ok(Report {
        decoded,
        emulated,
        stack_strings: facts.stack_strings,
        patterns: facts.patterns,
        decryptors: facts.decryptors,
        decryptor_inputs: inputs,
        truncated: facts.truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(args: Value) -> Result<Value, String> {
        decode_tool(&args)
    }

    #[test]
    fn auto_mode_gives_the_plain_decoding_before_the_guesses() {
        for (input, hex) in [
            ("aGVsbG8gd29ybGQ=", false),
            ("68656c6c6f20776f726c64", false),
            ("68656c6c6f20776f726c64", true),
        ] {
            let reply = decode(json!({"input": input, "hex": hex})).unwrap();
            assert_eq!(reply["results"][0]["text"], "hello world", "{reply}");
            assert!(reply["results"].as_array().unwrap().len() > 1, "{reply}");
        }
        // Text that is neither is what gets decrypted, not an answer.
        let reply = decode(json!({"input": "23>>?4z7?));=?"})).unwrap();
        assert!(reply["results"][0]["label"]
            .as_str()
            .unwrap()
            .starts_with("XOR"));
    }

    #[test]
    fn auto_mode_reads_bare_hex_and_says_so() {
        let reply = decode(json!({"input": "48656c6c6f21", "mode": "xor", "key": "0x00"})).unwrap();
        assert_eq!(reply["results"][0]["text"], "Hello!");
        assert!(reply["status"].as_str().unwrap().contains("read as hex"));
    }

    #[test]
    fn an_empty_or_bad_key_is_an_error_not_a_crash() {
        for key in ["hex:", "hex:zz", "hex:  "] {
            let reply = decode(json!({"input": "abc", "mode": "rc4", "key": key}));
            assert!(reply.is_err(), "{key}: {reply:?}");
        }
    }

    #[test]
    fn rc4_and_base64_round_trip() {
        // The usual vector: key "Key", plaintext "Plaintext".
        let reply =
            decode(json!({"input": "bbf316e8d940af0ad3", "mode": "rc4", "key": "Key"})).unwrap();
        assert_eq!(reply["results"][0]["text"], "Plaintext");
        for text in ["a", "ab", "abc", "abcd"] {
            let encoded = encode_base64(text.as_bytes());
            if encoded.len() >= 4 {
                assert_eq!(
                    decode_base64(&encoded).unwrap(),
                    text.as_bytes(),
                    "{encoded}"
                );
            }
        }
        assert_eq!(encode_base64(b"hello"), "aGVsbG8=");
    }

    #[test]
    fn calls_are_named_exactly() {
        assert_eq!(anti_debug_name("ptrace@plt").as_deref(), Some("ptrace"));
        assert_eq!(anti_debug_name("__fork").as_deref(), Some("fork"));
        assert_eq!(anti_debug_name("abort@@LIBC").as_deref(), Some("abort"));
        assert!(anti_debug_name("detect_frida").is_some());
        assert!(anti_debug_name("killer_feature").is_none());
        assert!(anti_debug_name("sigaction_helper").is_none());
        assert!(anti_debug_name("forkful").is_none());
    }

    #[test]
    fn arm_branches_are_not_calls() {
        for call in ["bl", "blx", "bleq", "blxne", "call", "bl.w"] {
            assert!(is_call(call), "{call}");
        }
        for branch in ["b", "ble", "blt", "bls", "blo", "blt.w", "blr", "blsr"] {
            assert!(!is_call(branch), "{branch}");
        }
    }

    #[test]
    fn syscall_numbers_belong_to_their_architecture() {
        assert_eq!(syscall_name(183, 117), Some("ptrace"));
        assert_eq!(syscall_name(183, 101), None, "nanosleep on arm64");
        assert_eq!(syscall_name(62, 101), Some("ptrace"));
        assert_eq!(syscall_name(40, 26), Some("ptrace"));
        assert_eq!(syscall_name(40, 268), Some("tgkill"));
        assert_eq!(syscall_name(3, 270), Some("tgkill"));
    }

    fn ins(address: u64, mnemonic: &str, op_str: &str) -> CodeInsItem {
        CodeInsItem {
            address,
            bytes: vec![0; 4],
            mnemonic: mnemonic.to_string(),
            op_str: op_str.to_string(),
            display_op_str: None,
            section: None,
            comment: None,
            target: None,
            json: None,
        }
    }

    fn strings_of(code: &[(&str, &str)]) -> Vec<String> {
        let mut frame = Frame::default();
        for (index, (mnemonic, operands)) in code.iter().enumerate() {
            frame.step(&ins(index as u64 * 4, mnemonic, operands));
        }
        let mut out = Vec::new();
        frame.strings(&mut HashSet::new(), &mut out);
        out.into_iter().map(|s| s.text).collect()
    }

    #[test]
    fn stack_strings_are_put_together_from_stores() {
        // AArch64: a value in two halves, then a store pair.
        let arm = [
            ("mov", "w8, #0x6568"),
            ("movk", "w8, #0x6c6c, lsl #16"),
            ("mov", "w9, #0x216f"),
            ("stp", "w8, w9, [sp, #8]"),
        ];
        assert_eq!(strings_of(&arm), ["hello!"]);
        let x86 = [
            ("mov", "dword ptr [rsp + 4], 0x6c6c6568"),
            ("mov", "byte ptr [rsp + 8], 0x6f"),
        ];
        assert_eq!(strings_of(&x86), ["hello"]);
        let below_frame = [
            ("mov", "dword ptr [rbp - 8], 0x74736574"),
            ("mov", "byte ptr [rbp - 4], 0"),
        ];
        assert_eq!(strings_of(&below_frame), ["test"]);
        let through_registers = [
            ("movabs", "rax, 0x2164726f77737361"),
            ("lea", "rdi, [rsp + 0x10]"),
            ("mov", "qword ptr [rdi], rax"),
        ];
        assert_eq!(strings_of(&through_registers), ["assword!"]);
    }

    #[test]
    fn a_value_that_changed_is_not_stored() {
        let loaded = [
            ("mov", "w8, #0x6568"),
            ("movk", "w8, #0x6c6c, lsl #16"),
            ("ldr", "w8, [x0]"),
            ("str", "w8, [sp]"),
        ];
        assert_eq!(strings_of(&loaded), Vec::<String>::new());
        let after_a_call = [
            ("mov", "eax, 0x6c6c6568"),
            ("call", "0x1000"),
            ("mov", "dword ptr [rsp], eax"),
        ];
        assert_eq!(strings_of(&after_a_call), Vec::<String>::new());
    }

    #[test]
    fn only_a_register_compared_with_itself_is_opaque() {
        let code = [
            ins(0, "tst", "w0, w0"),
            ins(4, "b.ne", "#0x20"),
            ins(8, "cmp", "w1, w1"),
            ins(12, "b.eq", "#0x20"),
            ins(16, "br", "x3"),
        ];
        let mut found = Vec::new();
        patterns_of(183, &code, &|_| None, &BTreeSet::new(), &mut found);
        let titles: Vec<&str> = found.iter().map(|f| f.title.as_str()).collect();
        assert_eq!(found.len(), 2, "{titles:?}");
        assert!(found.iter().all(|f| !f.patchable && !f.safe));
    }

    #[test]
    fn padding_is_not_a_trap() {
        let code = [
            ins(0, "ret", ""),
            ins(4, "int3", ""),
            ins(8, "int3", ""),
            ins(12, "int3", ""),
        ];
        let mut found = Vec::new();
        patterns_of(62, &code, &|_| None, &BTreeSet::new(), &mut found);
        assert!(found.is_empty(), "{found:?}");
    }
}
