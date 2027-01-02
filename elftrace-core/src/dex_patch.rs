//! Small edits to Java and Kotlin bytecode: make a method return a fixed
//! value, replace a constant, turn a branch round.
//!
//! Every edit keeps the size of the code, so nothing in the DEX has to move:
//! the bytes change in place and the header's checksum and SHA-1 are written
//! again. Code an early return leaves behind stays as it was and is never
//! reached, which the verifier accepts.

use crate::dex::{descriptor, Dex};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};

/// One edit of one method, named the way `dex_disasm` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexEdit {
    /// The DEX image, as the package names it (`classes2.dex`).
    pub dex: String,
    pub class: String,
    pub method: String,
    pub signature: String,
    #[serde(flatten)]
    pub change: Change,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Change {
    /// Return at once: `true`, `false`, a number, `null` for an object, and
    /// nothing for a `void` method.
    Return { value: String },
    /// The constant loaded by the instruction at `at`: any number that fits
    /// the register size, or any string (the DEX writer widens the instruction
    /// and adds a string it does not hold yet; the app only).
    Constant { at: usize, value: String },
    /// The opposite condition for the `if-*` at `at`.
    Branch { at: usize },
    /// Replace the whole method body with smali (a fragment or a full
    /// `.method` block). Needs the in-app DEX writer.
    Body { smali: String },
    /// Insert a call to a no-argument static `()V` method at `position`
    /// ("start" or "returns"). Needs the in-app DEX writer.
    Call { position: String, target: String },
    /// Add a method to a class from a full `.method` block.
    AddMethod { smali: String },
    /// Add a field to a class from a `.field` declaration.
    AddField { smali: String },
    /// Add a new class from a full `.class` block.
    AddClass { smali: String },
}

/// Where an edit goes and what it writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    /// Byte offset in the image.
    pub at: usize,
    pub bytes: Vec<u8>,
    /// Offset in code units of the first changed instruction, and how many units.
    pub offset: usize,
    pub units: usize,
}

/// The code item of the method an edit names.
fn method_code(dex: &Dex, edit: &DexEdit) -> Result<(usize, String), String> {
    let wanted = descriptor(&edit.class);
    let index = (0..dex.class_count())
        .find(|&i| dex.class_name(i).is_ok_and(|name| name == wanted))
        .ok_or_else(|| format!("{} has no class {wanted}", edit.dex))?;
    let (_, methods) = dex.outline(index)?;
    let method = methods
        .iter()
        .find(|m| m.name == edit.method && m.signature == edit.signature)
        .ok_or_else(|| format!("{wanted} has no method {}{}", edit.method, edit.signature))?;
    if method.code_offset == 0 {
        return Err(format!(
            "{wanted}->{}{} has no bytecode to change ({})",
            edit.method, edit.signature, method.access
        ));
    }
    Ok((method.code_offset, method.signature.clone()))
}

/// A whole number as typed: decimal or `0x` hex, with a sign, or true/false.
pub fn parse_number(text: &str) -> Result<i64, String> {
    let t = text.trim();
    match t {
        "true" => return Ok(1),
        "false" => return Ok(0),
        _ => {}
    }
    let (negative, digits) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t),
    };
    let value = match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16).ok().map(|v| v as i64),
        None => digits.parse::<i64>().ok(),
    };
    match value {
        Some(v) if negative => Ok(v.wrapping_neg()),
        Some(v) => Ok(v),
        None => Err(format!(
            "'{text}' is not a number: write 1, -1, 0x7f, true or false"
        )),
    }
}

fn units(words: &[u16]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// The shortest load of `value` into v0 for a 32-bit register.
fn load32(value: i32) -> Vec<u16> {
    if (-8..=7).contains(&value) {
        vec![(((value as u16) & 0xf) << 12) | 0x12]
    } else if i32::from(value as i16) == value {
        vec![0x13, value as u16]
    } else if value & 0xffff == 0 {
        vec![0x15, (value >> 16) as u16]
    } else {
        vec![0x14, value as u16, (value >> 16) as u16]
    }
}

/// The shortest load of `value` into v0/v1.
fn load64(value: i64) -> Vec<u16> {
    if i64::from(value as i16) == value {
        vec![0x16, value as u16]
    } else if i64::from(value as i32) == value {
        vec![0x17, value as u16, (value >> 16) as u16]
    } else if value & 0xffff_ffff_ffff == 0 {
        vec![0x19, (value >> 48) as u16]
    } else {
        vec![
            0x18,
            value as u16,
            (value >> 16) as u16,
            (value >> 32) as u16,
            (value >> 48) as u16,
        ]
    }
}

/// The code that returns `value` from a method returning `ret` (a type
/// descriptor), and the registers it needs.
fn early_return(ret: &str, value: &str) -> Result<(Vec<Vec<u16>>, u16), String> {
    let value = value.trim();
    let number = |what: &str| -> Result<i64, String> {
        if value.is_empty() {
            return Err(format!("say what {what} to return"));
        }
        parse_number(value)
    };
    Ok(match ret {
        "V" => (vec![vec![0x0e]], 0),
        "Z" => {
            let v = number("value")?;
            if v != 0 && v != 1 {
                return Err("a boolean method returns true or false".to_string());
            }
            (vec![load32(v as i32), vec![0x0f]], 1)
        }
        "B" | "S" | "C" | "I" => {
            let v = number("number")?;
            let (lo, hi) = match ret {
                "B" => (i64::from(i8::MIN), i64::from(i8::MAX)),
                "S" => (i64::from(i16::MIN), i64::from(i16::MAX)),
                "C" => (0, i64::from(u16::MAX)),
                _ => (i64::from(i32::MIN), i64::from(u32::MAX)),
            };
            if v < lo || v > hi {
                return Err(format!(
                    "{value} does not fit the method's type: {lo} to {hi}"
                ));
            }
            (vec![load32(v as i32), vec![0x0f]], 1)
        }
        "J" => (vec![load64(number("number")?), vec![0x10]], 2),
        "F" => {
            let v: f32 = value
                .parse()
                .map_err(|_| format!("'{value}' is not a number like 1.5"))?;
            (vec![load32(v.to_bits() as i32), vec![0x0f]], 1)
        }
        "D" => {
            let v: f64 = value
                .parse()
                .map_err(|_| format!("'{value}' is not a number like 1.5"))?;
            (vec![load64(v.to_bits() as i64), vec![0x10]], 2)
        }
        _ => {
            if !matches!(value, "" | "null") {
                return Err(
                    "a method that returns an object can only be made to return null".to_string(),
                );
            }
            (vec![vec![0x12], vec![0x11]], 1)
        }
    })
}

/// Why the desktop server cannot apply the rewritten-DEX edits.
pub(crate) const IN_APP_ONLY: &str = "this DEX edit needs the in-app DexFile editor; the desktop \
    server only changes instructions in place";

/// Whether an edit needs the DEX writer in the app.
pub fn needs_in_app(change: &Change) -> bool {
    matches!(
        change,
        Change::Body { .. }
            | Change::Call { .. }
            | Change::AddMethod { .. }
            | Change::AddField { .. }
            | Change::AddClass { .. }
    )
}

/// Plan one edit against the image as it is.
pub fn plan(image: &[u8], edit: &DexEdit) -> Result<Planned, String> {
    if needs_in_app(&edit.change) {
        return Err(IN_APP_ONLY.to_string());
    }
    let dex = Dex::parse(image)?;
    let (code_offset, signature) = method_code(&dex, edit)?;
    let layout = dex.layout(code_offset)?;
    let instruction_at = |at: usize| {
        layout
            .instructions
            .iter()
            .find(|(offset, _, _)| *offset == at)
            .copied()
            .ok_or_else(|| format!("no instruction starts at {at:#06x}"))
    };
    let word = |at: usize| {
        u16::from_le_bytes([
            image[layout.start + at * 2],
            image[layout.start + at * 2 + 1],
        ])
    };
    match &edit.change {
        Change::Return { value } => {
            // The verifier rejects the whole class otherwise.
            if edit.method == "<init>" {
                return Err(
                    "a constructor has to call its parent's constructor before it returns"
                        .to_string(),
                );
            }
            let ret = signature.rsplit(')').next().unwrap_or("V");
            let (code, registers) = early_return(ret, value)?;
            if layout.registers < registers {
                return Err("the method has no register free to hold the value".to_string());
            }
            let length: usize = code.iter().map(Vec::len).sum();
            // Cover whole instructions; what is left over becomes nops.
            let end = layout
                .instructions
                .iter()
                .map(|(offset, units, _)| offset + units)
                .find(|end| *end >= length)
                .ok_or("the method is too short for a return")?;
            if layout
                .instructions
                .iter()
                .any(|(offset, _, opcode)| *offset < end && *opcode == 0)
            {
                return Err("the method is too short for a return".to_string());
            }
            // A jump into the middle of the new code would not land on an instruction.
            let mut first = 0;
            for instruction in &code {
                let inside = first + 1..first + instruction.len();
                if layout
                    .targets
                    .iter()
                    .any(|t| *t >= 0 && inside.contains(&(*t as usize)))
                {
                    return Err(
                        "a jump lands inside the new code; try a value between -8 and 7"
                            .to_string(),
                    );
                }
                first += instruction.len();
            }
            let mut words: Vec<u16> = code.concat();
            words.resize(end, 0);
            Ok(Planned {
                at: layout.start,
                bytes: units(&words),
                offset: 0,
                units: end,
            })
        }
        Change::Constant { at, value } => {
            let (_, size, opcode) = instruction_at(*at)?;
            let first = word(*at);
            let register = first & 0xff00;
            let fits = |lo: i64, hi: i64, v: i64| -> Result<i64, String> {
                if v < lo || v > hi {
                    Err(format!(
                        "{value} does not fit this instruction: {lo} to {hi}. Only a constant of the same size can go in"
                    ))
                } else {
                    Ok(v)
                }
            };
            let words: Vec<u16> = match opcode {
                0x12 => {
                    let v = fits(-8, 7, parse_number(value)?)?;
                    vec![(first & 0x0fff) | (((v as u16) & 0xf) << 12)]
                }
                0x13 | 0x16 => {
                    let v = fits(
                        i64::from(i16::MIN),
                        i64::from(i16::MAX),
                        parse_number(value)?,
                    )?;
                    vec![first, v as u16]
                }
                0x14 | 0x17 => {
                    let hi = if opcode == 0x14 {
                        i64::from(u32::MAX)
                    } else {
                        i64::from(i32::MAX)
                    };
                    let v = fits(i64::from(i32::MIN), hi, parse_number(value)?)?;
                    vec![first, v as u16, (v >> 16) as u16]
                }
                0x15 => {
                    let v = parse_number(value)?;
                    if v & 0xffff != 0 || v < i64::from(i32::MIN) || v > i64::from(u32::MAX) {
                        return Err(format!(
                            "{value} does not fit this instruction: it holds only the top 16 bits (0x10000, 0x7f0000)"
                        ));
                    }
                    vec![first, (v >> 16) as u16]
                }
                0x18 => {
                    let v = parse_number(value)?;
                    vec![
                        first,
                        v as u16,
                        (v >> 16) as u16,
                        (v >> 32) as u16,
                        (v >> 48) as u16,
                    ]
                }
                0x19 => {
                    let v = parse_number(value)?;
                    if v & 0xffff_ffff_ffff != 0 {
                        return Err(format!(
                            "{value} does not fit this instruction: it holds only the top 16 bits"
                        ));
                    }
                    vec![first, (v >> 48) as u16]
                }
                0x1a | 0x1b => {
                    let index = dex.find_string(value).ok_or_else(|| {
                        format!(
                            "the DEX has no string \"{value}\"; only a string it already holds can go in"
                        )
                    })?;
                    if opcode == 0x1a {
                        let index = u16::try_from(index).map_err(|_| {
                            "that string is too far into the table for this instruction".to_string()
                        })?;
                        vec![register | 0x1a, index]
                    } else {
                        vec![register | 0x1b, index as u16, (index >> 16) as u16]
                    }
                }
                _ => {
                    return Err(format!(
                        "the instruction at {at:#06x} does not load a constant"
                    ))
                }
            };
            debug_assert_eq!(words.len(), size);
            Ok(Planned {
                at: layout.start + at * 2,
                bytes: units(&words),
                offset: *at,
                units: size,
            })
        }
        Change::Branch { at } => {
            let (_, size, opcode) = instruction_at(*at)?;
            if !(0x32..=0x3d).contains(&opcode) {
                return Err(format!("the instruction at {at:#06x} is not an if"));
            }
            // if-eq/if-ne, if-lt/if-ge, if-gt/if-le and the -z forms come in pairs.
            let flipped = opcode ^ 1;
            let first = (word(*at) & 0xff00) | u16::from(flipped);
            let mut words = vec![first];
            words.extend((1..size).map(|i| word(at + i)));
            Ok(Planned {
                at: layout.start + at * 2,
                bytes: units(&words),
                offset: *at,
                units: size,
            })
        }
        Change::Body { .. }
        | Change::Call { .. }
        | Change::AddMethod { .. }
        | Change::AddField { .. }
        | Change::AddClass { .. } => Err(IN_APP_ONLY.to_string()),
    }
}

/// Recompute the Adler-32 checksum and SHA-1 signature in the header, over
/// the size the header gives.
pub fn fix_header(image: &mut [u8]) {
    if image.len() < 0x70 {
        return;
    }
    let size = u32::from_le_bytes([image[0x20], image[0x21], image[0x22], image[0x23]]) as usize;
    let end = size.clamp(0x70, image.len());
    let digest = Sha1::digest(&image[32..end]);
    image[12..32].copy_from_slice(&digest);
    let checksum = crate::dex::adler32(&image[12..end]);
    image[8..12].copy_from_slice(&checksum.to_le_bytes());
}

/// The image with `edits` applied in order. Two edits may not change the
/// same code units.
pub fn apply(image: &[u8], edits: &[&DexEdit]) -> Result<Vec<u8>, String> {
    let mut out = image.to_vec();
    let mut taken: Vec<(usize, usize)> = Vec::new();
    for edit in edits {
        let planned = plan(&out, edit)?;
        let range = (planned.at, planned.at + planned.bytes.len());
        if taken.iter().any(|(a, b)| range.0 < *b && *a < range.1) {
            return Err(format!(
                "two edits change the same code in {}->{}{}",
                descriptor(&edit.class),
                edit.method,
                edit.signature
            ));
        }
        taken.push(range);
        out[range.0..range.1].copy_from_slice(&planned.bytes);
    }
    fix_header(&mut out);
    Ok(out)
}

/// Apply edits in the app through the Java DexFile editor when a JVM is
/// alive; on the desktop (or in tests without JNI) fall back to the in-place
/// Rust edits. Returns one part per DEX, more than one when a 64K table is
/// full and the Java writer split the classes.
pub fn apply_parts(image: &[u8], edits: &[&DexEdit]) -> Result<Vec<Vec<u8>>, String> {
    if crate::jni_bridge::has_live_vm() {
        let json =
            serde_json::to_string(&edits.iter().map(|edit| (*edit).clone()).collect::<Vec<_>>())
                .map_err(|e| format!("cannot encode the edits: {e}"))?;
        return crate::jni_bridge::java_dex_apply(image, &json);
    }
    if edits.iter().any(|edit| needs_in_app(&edit.change)) {
        return Err(IN_APP_ONLY.to_string());
    }
    Ok(vec![apply(image, edits)?])
}
