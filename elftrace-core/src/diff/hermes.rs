//! The build diff for Hermes bundles.
//!
//! A new bundle renumbers its strings, functions and literal buffers, so the
//! raw operands of nearly every function differ. An instruction is therefore
//! read with those resolved: the string, the closure's name, the object literal.
//! What one function did to its registers is told by the order they appear in.
//!
//! Code comes in two readings. The `shape` leaves out what an unrelated change
//! moves (register numbers, cache slots, jump distances) and is what similarity
//! and the side-by-side rows go by. The hash of the whole function keeps
//! registers and jumps, renumbered from its start; equal hashes are the same code.

use super::*;
use crate::hermes::HermesBundle;
use hbc_decomp::file::LiteralValue;
use hbc_decomp::{BytecodeFile, BytecodeFormat, Instruction, OperandType, OperandValue};

/// A large React Native bundle has some 60,000.
const MAX_BUNDLE_FUNCTIONS: usize = 250_000;
/// Longest string shown in a row, in characters.
const SHOWN_TEXT: usize = 100;
/// An object literal shows this many of its entries.
const SHOWN_ENTRIES: usize = 12;
/// Functions between two pairs are paired by their place when they share this.
const PLACE_THRESHOLD: f64 = 0.3;

struct Reading {
    text: String,
    shape: u64,
    /// Everything that is the same after a rebuild, registers numbered from the
    /// start of the function.
    exact: u64,
}

/// What the operands of one instruction refer to.
#[derive(Default)]
struct Found {
    strings: BTreeSet<String>,
    closures: BTreeSet<String>,
}

fn quoted(text: &str) -> String {
    let mut shown: String = text.chars().take(SHOWN_TEXT).collect();
    if shown.len() < text.len() {
        shown.push('…');
    }
    format!("{shown:?}")
}

fn literal(value: &LiteralValue, found: &mut Found) -> String {
    match value {
        LiteralValue::Null => "null".to_string(),
        LiteralValue::Undefined => "undefined".to_string(),
        LiteralValue::Bool(value) => value.to_string(),
        LiteralValue::Number(value) => value.to_string(),
        LiteralValue::Integer(value) => value.to_string(),
        LiteralValue::String(text) => {
            found.strings.insert(text.clone());
            quoted(text)
        }
    }
}

/// `{"a": 1, "b": null}` or `[1, 2]`, and a hash of all of it.
fn literals(
    keys: Option<&[LiteralValue]>,
    values: &[LiteralValue],
    found: &mut Found,
) -> (String, u64) {
    let mut entries = Vec::with_capacity(values.len());
    for (at, value) in values.iter().enumerate() {
        let value = literal(value, found);
        entries.push(match keys.and_then(|keys| keys.get(at)) {
            Some(key) => format!("{}: {value}", literal(key, found)),
            None => value,
        });
    }
    let hash = fnv1a(entries.join("\0").as_bytes());
    let more = entries.len().saturating_sub(SHOWN_ENTRIES);
    entries.truncate(SHOWN_ENTRIES);
    if more > 0 {
        entries.push(format!("… {more} more"));
    }
    let list = entries.join(", ");
    let shown = if keys.is_some() {
        format!("{{{list}}}")
    } else {
        format!("[{list}]")
    };
    (shown, hash)
}

struct Reader<'a> {
    bundle: &'a HermesBundle,
    kinds: Vec<Kind>,
    /// Registers of this function in the order they appear.
    registers: HashMap<u32, u32>,
}

/// The literal an instruction builds, and how many operands from the second
/// on only say where it is.
fn built_from(
    file: &BytecodeFile,
    name: &str,
    operands: &[u32],
    found: &mut Found,
) -> Option<(String, u64, usize)> {
    if name.starts_with("NewArrayWithBuffer") {
        let &[_, _, count, offset] = operands else {
            return None;
        };
        let values = file.read_array_buffer_series(offset, count).ok()?;
        let (text, hash) = literals(None, &values, found);
        return Some((text, hash, 1));
    }
    let (keys, count, values, first) = match (name, operands) {
        // Up to v96: a size hint, the count and both offsets.
        ("NewObjectWithBuffer" | "NewObjectWithBufferLong", &[_, _, count, keys, values]) => {
            (keys, count, values, 1)
        }
        // Later: an entry of the shape table and the offset of the values.
        ("NewObjectWithBuffer" | "NewObjectWithBufferLong", &[_, shape, values]) => {
            let shape = file.shape_at(shape)?;
            (shape.key_buffer_offset, shape.num_props, values, 1)
        }
        (
            "NewObjectWithBufferAndParent" | "NewTypedObjectWithBuffer",
            &[_, _, shape, values, ..],
        ) => {
            let shape = file.shape_at(shape)?;
            (shape.key_buffer_offset, shape.num_props, values, 2)
        }
        _ => return None,
    };
    let keys = file.read_key_buffer_series(keys, count).ok()?;
    let values = file.read_value_buffer_series(values, count).ok()?;
    let (text, hash) = literals(Some(&keys), &values, found);
    Some((text, hash, first))
}

/// The strings in the object or array literal an instruction builds.
pub(crate) fn literal_strings(
    file: &BytecodeFile,
    format: &BytecodeFormat,
    instruction: &Instruction,
) -> BTreeSet<String> {
    let mut found = Found::default();
    if let Some(definition) = format.definitions.get(instruction.opcode as usize) {
        built_from(file, &definition.name, &numbers_of(instruction), &mut found);
    }
    found.strings
}

fn numbers_of(instruction: &Instruction) -> Vec<u32> {
    let operands = instruction.operands.iter();
    operands
        .map(|operand| operand.value.as_u32().unwrap_or(0))
        .collect()
}

/// One instruction as text, now and with the string `from` replaced.
pub(crate) fn line_with_string(
    bundle: &HermesBundle,
    function: u32,
    offset: u32,
    from: &str,
    to: &str,
) -> (String, String) {
    let mut line = String::new();
    Reader::new(bundle).function(function, true, &mut Found::default(), |at, reading| {
        if at == offset {
            line = reading.text;
        }
    });
    let after = line.replace(&quoted(from), &quoted(to));
    (line, after)
}

impl Reader<'_> {
    fn read(&mut self, instruction: &Instruction, shown: bool, found: &mut Found) -> Reading {
        let bundle = self.bundle;
        let file = bundle.file();
        let definition = bundle.format().definitions.get(instruction.opcode as usize);
        let name = definition.map_or("?", |d| d.name.as_str());
        let kind = self.kinds[instruction.opcode as usize];
        let built = if kind == Kind::Literal {
            built_from(file, name, &numbers_of(instruction), found)
        } else {
            None
        };
        // Several forms of one instruction differ only in the operand width.
        let family = name
            .trim_end_matches("LongIndex")
            .trim_end_matches("Short")
            .trim_end_matches("Long");
        let last = instruction.operands.len().saturating_sub(1);
        let mut line = Line {
            text: shown.then(|| name.to_string()),
            operands: 0,
            shape: Fnv::new(family),
            exact: Fnv::new(family),
        };
        for (at, operand) in instruction.operands.iter().enumerate() {
            let number = operand.value.as_u32().unwrap_or(0);
            let register = matches!(operand.ty, OperandType::Reg8 | OperandType::Reg32);
            if let Some((text, hash, first)) = &built {
                if at == *first {
                    line.push(|| text.clone(), &hash.to_le_bytes(), &hash.to_le_bytes());
                }
                if at >= *first && !register {
                    continue;
                }
            }
            let bytes = &number.to_le_bytes();
            match (operand.ty, &operand.value) {
                _ if register => {
                    let next = self.registers.len() as u32;
                    let order = *self.registers.entry(number).or_insert(next);
                    line.push(|| format!("r{number}"), b"r", &order.to_le_bytes());
                }
                (OperandType::UInt8S | OperandType::UInt16S | OperandType::UInt32S, _) => {
                    match file.string_at(number) {
                        Some(entry) => {
                            let text = &entry.value;
                            if !found.strings.contains(text) {
                                found.strings.insert(text.clone());
                            }
                            line.push(|| quoted(text), text.as_bytes(), text.as_bytes());
                        }
                        None => line.push(|| number.to_string(), bytes, bytes),
                    }
                }
                (OperandType::Addr8 | OperandType::Addr32, value) => {
                    let distance = value.as_i32().unwrap_or(0);
                    let target = i64::from(instruction.offset) + i64::from(distance);
                    let show = || match kind {
                        Kind::Switch => "table".to_string(),
                        _ => format!("0x{target:x}"),
                    };
                    line.push(show, b"", &distance.to_le_bytes());
                }
                (_, OperandValue::F64(value)) => {
                    let bytes = &value.to_le_bytes();
                    line.push(|| value.to_string(), bytes, bytes);
                }
                (OperandType::Imm32, value) => {
                    let value = value.as_i32().unwrap_or(0);
                    let bytes = &value.to_le_bytes();
                    line.push(|| value.to_string(), bytes, bytes);
                }
                _ if kind == Kind::Function && at == last => {
                    let child = bundle.name_of(number);
                    let same = if is_bundle_name(&child) {
                        child.as_str()
                    } else {
                        "function"
                    };
                    found.closures.insert(same.to_string());
                    line.push(|| child.clone(), same.as_bytes(), same.as_bytes());
                }
                _ if kind == Kind::BigInt => {
                    let text = file.bigint_at(number).unwrap_or_default();
                    line.push(|| text.clone(), text.as_bytes(), text.as_bytes());
                }
                // The compiled pattern; its text is one of the strings.
                _ if kind == Kind::RegExp => line.push(|| "regexp".to_string(), b"", b""),
                // A place in a jump table or in the property cache.
                _ if matches!(kind, Kind::Switch | Kind::Property) => {
                    line.push(|| number.to_string(), b"", b"");
                }
                // A variable's slot. The scope of a whole bundle has thousands,
                // and one more variable moves those behind it.
                (OperandType::UInt16, _) if kind == Kind::Scope => {
                    line.push(|| number.to_string(), b"", b"");
                }
                _ if kind == Kind::Scope => line.push(|| number.to_string(), b"", bytes),
                _ => line.push(|| number.to_string(), bytes, bytes),
            }
        }
        Reading {
            text: line.text.unwrap_or_default(),
            shape: line.shape.0,
            exact: line.exact.0,
        }
    }
}

/// What the plain numbers of an instruction mean.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Plain,
    Literal,
    Function,
    BigInt,
    RegExp,
    Switch,
    Property,
    Scope,
}

fn kind_of(name: &str) -> Kind {
    let function = (name.starts_with("Create") && name.contains("Closure"))
        || name.starts_with("CreateBaseClass")
        || name.starts_with("CreateDerivedClass");
    match name {
        _ if function => Kind::Function,
        _ if name.contains("WithBuffer") => Kind::Literal,
        _ if name.starts_with("LoadConstBigInt") => Kind::BigInt,
        "CreateRegExp" => Kind::RegExp,
        _ if name.contains("Switch") => Kind::Switch,
        _ if name.contains("ById") => Kind::Property,
        _ if name.contains("Environment") => Kind::Scope,
        _ => Kind::Plain,
    }
}

struct Fnv(u64);

impl Fnv {
    fn new(start: &str) -> Self {
        let mut hash = Self(0xcbf2_9ce4_8422_2325);
        hash.push(start.as_bytes());
        hash
    }

    /// The length goes in too, so two operands never read as one.
    fn push(&mut self, bytes: &[u8]) {
        for byte in (bytes.len() as u32).to_le_bytes().iter().chain(bytes) {
            self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
}

struct Line {
    /// Only for the rows of a page: most lines are just compared.
    text: Option<String>,
    operands: usize,
    shape: Fnv,
    exact: Fnv,
}

impl Line {
    fn push(&mut self, show: impl FnOnce() -> String, shape: &[u8], exact: &[u8]) {
        if let Some(text) = &mut self.text {
            text.push_str(if self.operands == 0 { " " } else { ", " });
            text.push_str(&show());
        }
        self.operands += 1;
        self.shape.push(shape);
        self.exact.push(exact);
    }
}

/// A minifier hands out short names again in every build.
fn is_bundle_name(name: &str) -> bool {
    name.chars().count() > 3 && !name.starts_with("func_")
}

impl<'a> Reader<'a> {
    fn new(bundle: &'a HermesBundle) -> Self {
        let definitions = bundle.format().definitions.iter();
        let mut kinds: Vec<Kind> = definitions.map(|d| kind_of(&d.name)).collect();
        kinds.resize(256, Kind::Plain);
        Self {
            bundle,
            kinds,
            registers: HashMap::new(),
        }
    }

    /// Nothing for a function that cannot be decoded.
    fn function(
        &mut self,
        id: u32,
        shown: bool,
        found: &mut Found,
        mut each: impl FnMut(u32, Reading),
    ) {
        let (file, format) = (self.bundle.file(), self.bundle.format());
        self.registers.clear();
        for instruction in file
            .decode_function_instructions(format, id)
            .unwrap_or_default()
        {
            let reading = self.read(&instruction, shown, found);
            each(instruction.offset, reading);
        }
    }
}

fn extract(bundle: &HermesBundle, doing: &str) -> Result<(Vec<Function>, bool), String> {
    let headers = &bundle.file().function_headers;
    let mut functions = Vec::with_capacity(headers.len().min(MAX_BUNDLE_FUNCTIONS));
    let mut reader = Reader::new(bundle);
    for (index, header) in headers.iter().take(MAX_BUNDLE_FUNCTIONS).enumerate() {
        if index.is_multiple_of(256) {
            crate::request::check()?;
            crate::request::progress(index as u64, headers.len() as u64, doing);
        }
        let id = index as u32;
        let name = bundle.name_of(id);
        let mut body = Fnv::new("");
        body.push(&header.param_count().to_le_bytes());
        let (mut count, mut shapes, mut found) = (0, Vec::new(), Found::default());
        reader.function(id, false, &mut found, |_, reading| {
            count += 1;
            shapes.push(reading.shape);
            body.push(&reading.exact.to_le_bytes());
        });
        functions.push(Function {
            named: is_bundle_name(&name),
            name,
            id: Some(id),
            address: u64::from(header.offset()),
            size: u64::from(header.bytecode_size_in_bytes()),
            thumb: false,
            body_hash: body.0,
            block_count: count,
            blocks: Vec::new(),
            block_hashes: shapes.into_iter().collect(),
            strings: found.strings,
            calls: found.closures,
        });
    }
    Ok((functions, headers.len() > MAX_BUNDLE_FUNCTIONS))
}

/// The instructions of one function, one to a block, for the rows of a page.
fn listing(bundle: &HermesBundle, function: &Function) -> Vec<Block> {
    let mut blocks = Vec::new();
    let id = function.id.unwrap_or(0);
    Reader::new(bundle).function(id, true, &mut Found::default(), |offset, reading| {
        blocks.push(Block {
            hash: reading.shape,
            instructions: vec![DiffInsn {
                address: u64::from(offset),
                bytes: Vec::new(),
                text: reading.text,
                kind: InsnKind::Other,
                target: None,
            }],
        });
    });
    blocks
}

/// Every pair with the same code, in file order: small functions repeat.
fn same_code(old: &[Function], new: &[Function]) -> Vec<(usize, usize)> {
    let mut waiting: HashMap<u64, std::collections::VecDeque<usize>> = HashMap::new();
    for (index, function) in old.iter().enumerate() {
        waiting
            .entry(function.body_hash)
            .or_default()
            .push_back(index);
    }
    new.iter()
        .enumerate()
        .filter_map(|(index, function)| {
            let old_index = waiting.get_mut(&function.body_hash)?.pop_front()?;
            Some((old_index, index))
        })
        .collect()
}

/// Functions left over between the same two neighbours on both sides.
fn same_place(old: &[Function], new: &[Function], matching: &Matching) -> Vec<(usize, usize)> {
    let mut partner: Vec<Option<usize>> = vec![None; old.len()];
    for &(old_index, new_index, _) in &matching.pairs {
        partner[old_index] = Some(new_index);
    }
    let mut found = Vec::new();
    let mut start = 0;
    while start < old.len() {
        if partner[start].is_some() {
            start += 1;
            continue;
        }
        let end = (start..old.len())
            .find(|at| partner[*at].is_some())
            .unwrap_or(old.len());
        let before = if start == 0 {
            Some(0)
        } else {
            partner[start - 1].map(|at| at + 1)
        };
        let after = if end == old.len() {
            Some(new.len())
        } else {
            partner[end]
        };
        if let (Some(before), Some(after)) = (before, after) {
            if after.checked_sub(before) == Some(end - start) {
                found.extend((start..end).zip(before..after).filter(|&(old_at, new_at)| {
                    !matching.used_new[new_at]
                        && similarity(&old[old_at], &new[new_at]).0 >= PLACE_THRESHOLD
                }));
            }
        }
        start = end;
    }
    found
}

fn table_changes(old: &HermesBundle, new: &HermesBundle, limit: usize) -> StringChanges {
    fn table(bundle: &HermesBundle) -> BTreeSet<&str> {
        let strings = bundle.file().strings.iter();
        strings.map(|entry| entry.value.as_str()).collect()
    }
    let (old, new) = (table(old), table(new));
    let pick = |from: &BTreeSet<&str>, other: &BTreeSet<&str>| {
        let only: Vec<&str> = from.difference(other).copied().collect();
        let shown = only.iter().take(limit).map(|text| (*text).to_string());
        (only.len(), shown.collect())
    };
    let (added, added_values) = pick(&new, &old);
    let (removed, removed_values) = pick(&old, &new);
    StringChanges {
        added,
        removed,
        added_values,
        removed_values,
    }
}

/// Compare two bundles, which may have different bytecode versions.
pub fn diff_bundles(
    old_bundle: &HermesBundle,
    new_bundle: &HermesBundle,
    paths: (&str, &str),
    options: &DiffOptions,
) -> Result<BuildDiff, String> {
    let (old, old_truncated) = extract(old_bundle, "reading the older bundle")?;
    let (new, new_truncated) = extract(new_bundle, "reading the newer bundle")?;
    let mut matching = Matching::new(old.len(), new.len());
    matching.take(same_code(&old, &new), "body");
    matching.take(name_pairs(&old, &new), "name");
    let placed = same_place(&old, &new, &matching);
    matching.take(placed, "place");
    let similar = candidate_pairs(&old, &new, &matching.used_old, &matching.used_new)?;
    matching.take(similar.into_iter().map(|(a, b, _)| (a, b)), "similarity");

    let side = |path: &str, bundle: &HermesBundle, functions: &[Function]| BuildSide {
        path: path.to_string(),
        arch: format!("hermes v{}", bundle.file().header.version),
        function_count: functions.len(),
        named: functions.iter().filter(|function| function.named).count(),
    };
    let sides = (
        side(paths.0, old_bundle, &old),
        side(paths.1, new_bundle, &new),
    );
    let mut report = report(
        (&old, &new),
        sides,
        &matching,
        &|function| listing(old_bundle, function),
        &|function| listing(new_bundle, function),
        |old, new| old.body_hash == new.body_hash,
        options,
    )?;
    report.truncated = old_truncated || new_truncated;
    report.string_table = Some(table_changes(old_bundle, new_bundle, options.limit()));
    Ok(report)
}
