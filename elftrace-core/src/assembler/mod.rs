//! A small assembler for patches. It takes the syntax the listings show, so an
//! instruction can be edited in place, and covers what patches need: moves,
//! arithmetic, compares, loads and stores, branches, calls and returns. Other
//! ARM and AArch64 lines are looked up in the disassembler (`search.rs`), so
//! they have to be written as a listing prints them. What neither knows is
//! refused; raw bytes work for every instruction.
//!
//! `tests/assembler_tests.rs` compares it with the NDK's assembler and assembles
//! the listings of the fixtures back.

mod arm;
mod arm64;
mod search;
mod thumb;
mod x86;

/// The instruction set of a place in an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Arm64,
    Arm,
    Thumb,
    X86,
    X64,
}

/// More would not be a patch.
const MAX_INSTRUCTIONS: usize = 64;

impl Mode {
    pub fn of(e_machine: u32, thumb: bool) -> Option<Self> {
        Some(match e_machine {
            183 => Self::Arm64,
            40 if thumb => Self::Thumb,
            40 => Self::Arm,
            62 => Self::X64,
            3 => Self::X86,
            _ => return None,
        })
    }
}

/// Assemble one or more instructions, separated by `;` or line breaks, as they
/// are placed at `address`.
pub fn assemble(mode: Mode, text: &str, address: u64) -> Result<Vec<u8>, String> {
    let lines: Vec<&str> = text
        .split([';', '\n'])
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.is_empty() {
        return Err("Enter an instruction or raw hex bytes".to_string());
    }
    if lines.len() > MAX_INSTRUCTIONS {
        return Err(format!("More than {MAX_INSTRUCTIONS} instructions"));
    }
    let mut out = Vec::new();
    for line in lines {
        let ins = Ins::parse(line)?;
        let at = address.wrapping_add(out.len() as u64);
        let bytes = match mode {
            Mode::Arm64 => arm64::encode(&ins, at),
            Mode::Arm => arm::encode(&ins, at),
            Mode::Thumb => thumb::encode(&ins, at),
            Mode::X86 => x86::encode(&ins, at, false),
            Mode::X64 => x86::encode(&ins, at, true),
        }
        // What an encoder does not know may still be found by its listing. A
        // number that is out of range stays refused.
        .or_else(|e| {
            let found = (!e.contains("does not fit")).then(|| search::encode(mode, line, at));
            found.flatten().ok_or(e)
        })
        .map_err(|e| format!("{line}: {e}"))?;
        out.extend(bytes);
    }
    Ok(out)
}

/// An instruction in lower case, split at the commas between its operands.
struct Ins {
    name: String,
    ops: Vec<String>,
}

impl Ins {
    fn parse(line: &str) -> Result<Self, String> {
        if !line.is_ascii() {
            return Err(format!("{line}: only ASCII text can be assembled"));
        }
        let line = line.to_ascii_lowercase();
        let (name, rest) = line.split_once(char::is_whitespace).unwrap_or((&line, ""));
        let mut ops = Vec::new();
        let mut depth = 0;
        let mut current = String::new();
        for c in rest.chars() {
            match c {
                '[' | '{' => depth += 1,
                ']' | '}' => depth -= 1,
                ',' if depth == 0 => {
                    ops.push(current.trim().to_string());
                    current.clear();
                    continue;
                }
                _ => {}
            }
            current.push(c);
        }
        if depth != 0 {
            return Err(format!("{line}: a bracket is not closed"));
        }
        if !current.trim().is_empty() || !ops.is_empty() {
            ops.push(current.trim().to_string());
        }
        if ops.iter().any(String::is_empty) {
            return Err(format!("{line}: an operand is missing"));
        }
        Ok(Self {
            name: name.to_string(),
            ops,
        })
    }

    fn refs(&self) -> Vec<&str> {
        self.ops.iter().map(String::as_str).collect()
    }
}

/// `#16`, `-0x10`, `4096`
fn number(text: &str) -> Option<i128> {
    let text = text.trim();
    let text = text.strip_prefix('#').unwrap_or(text).trim();
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let value = match digits.strip_prefix("0x") {
        Some(hex) if !hex.starts_with('+') => u64::from_str_radix(hex, 16).ok()?,
        None if digits.starts_with(|c: char| c.is_ascii_digit()) => digits.parse().ok()?,
        _ => return None,
    };
    let value = i128::from(value);
    Some(if negative { -value } else { value })
}

fn need_number(text: &str) -> Result<i128, String> {
    number(text).ok_or_else(|| format!("'{text}' is not a number"))
}

/// A number the instruction holds in `range`.
fn within(value: i128, range: std::ops::RangeInclusive<i128>) -> Result<u32, String> {
    if range.contains(&value) {
        Ok(value as u32)
    } else {
        Err(format!(
            "{value:#x} does not fit: this instruction takes {} to {}",
            range.start(),
            range.end()
        ))
    }
}

/// The distance to a branch target as a field of `bits` in units of `unit` bytes.
fn distance(target: i128, from: u64, unit: i128, bits: u32) -> Result<u32, String> {
    let bytes = i128::from((target as u64).wrapping_sub(from) as i64);
    if bytes % unit != 0 {
        return Err(format!(
            "the target {target:#x} is not a multiple of {unit} bytes away"
        ));
    }
    let limit = 1i128 << (bits - 1);
    let steps = bytes / unit;
    if !(-limit..limit).contains(&steps) {
        let reach = limit * unit;
        let reach = if reach >= 1 << 20 {
            format!("{} MB", reach >> 20)
        } else {
            format!("{reach} bytes")
        };
        return Err(format!(
            "the target {target:#x} is out of range: this branch reaches {reach}"
        ));
    }
    Ok(steps as u32 & (u32::MAX >> (32 - bits)))
}

fn unknown(ins: &Ins) -> String {
    format!(
        "'{}' with these operands is not supported here; raw hex bytes work for any instruction",
        ins.name
    )
}

/// The number of an ARM condition, for both instruction sets.
fn condition(name: &str) -> Option<u32> {
    Some(match name {
        "eq" => 0,
        "ne" => 1,
        "cs" | "hs" => 2,
        "cc" | "lo" => 3,
        "mi" => 4,
        "pl" => 5,
        "vs" => 6,
        "vc" => 7,
        "hi" => 8,
        "ls" => 9,
        "ge" => 10,
        "lt" => 11,
        "gt" => 12,
        "le" => 13,
        "al" => 14,
        _ => return None,
    })
}
