//! For what the hand-written ARM encoders do not know (vector and floating
//! point, exclusive loads, barriers and the rest): find the word that the
//! listing's own disassembler prints as the line that was typed.
//!
//! An index of one example per mnemonic and operand layout is made on first use
//! by going through the opcode bits. From an example, the bits that change each
//! operand are tried until every operand is the typed one. Nothing is returned
//! that does not read back as the typed line, so a wrong encoding cannot come
//! out of here; a line that is not found is refused as before.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use capstone::Capstone;
use rayon::prelude::*;

use super::Mode;

/// An instruction as the listing prints it: `layout` is the mnemonic and the
/// operands with their values taken out, `values` are those.
#[derive(Debug, PartialEq)]
struct Text {
    layout: String,
    values: Vec<String>,
}

/// Words that are part of the operand's form rather than a value.
const FIXED: &[&str] = &[
    "lsl", "lsr", "asr", "ror", "rrx", "msl", "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth",
    "sxtw", "sxtx",
];

/// Put the class of a register in the layout: `x`, `w` and so on, `r` for the
/// core registers of 32-bit ARM. Anything else is a name (a condition, a system
/// register, a barrier), whose value the search has to find.
fn class(word: &str) -> char {
    match word {
        "sp" | "fp" | "lr" | "ip" | "sl" | "sb" | "pc" => return 'r',
        "xzr" => return 'x',
        "wzr" | "wsp" => return 'w',
        _ => {}
    }
    let mut chars = word.chars();
    let Some(c @ ('x' | 'w' | 'b' | 'h' | 's' | 'd' | 'q' | 'v' | 'r')) = chars.next() else {
        return 'n';
    };
    let last = match c {
        'x' | 'w' => 30,
        'r' => 15,
        _ => 31,
    };
    // A register there is not (`x99`) has a layout of its own, which nothing
    // in the index has.
    match chars.as_str().parse::<u32>() {
        Ok(number) if number <= last => c,
        _ => 'n',
    }
}

/// `#0x10`, `16`, `#-0` and `#1.00000000` as one spelling each.
fn value_of(number: &str) -> String {
    let (negative, digits) = match number.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, number),
    };
    let parsed = match digits.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => digits.parse().ok(),
    };
    match parsed {
        Some(0) => "0".to_string(),
        Some(value) if negative => format!("-{value}"),
        Some(value) => value.to_string(),
        None => number
            .parse::<f64>()
            .map_or_else(|_| number.to_string(), |f| format!("f{f}")),
    }
}

fn text(mnemonic: &str, operands: &str) -> Text {
    let mut layout = format!("{mnemonic} ");
    let mut values = Vec::new();
    let bytes = operands.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_whitespace() || c == b'#' {
            i += 1;
        } else if i > 0 && bytes[i - 1] == b'.' && c.is_ascii_alphanumeric() {
            // `v0.4s`: the arrangement is part of the instruction's form.
            while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                layout.push(bytes[i] as char);
                i += 1;
            }
        } else if c.is_ascii_digit()
            || (c == b'-' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit))
        {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.') {
                // A signed exponent, as in `1.0e-3`.
                i += if bytes[i] == b'e' && bytes.get(i + 1) == Some(&b'-') {
                    2
                } else {
                    1
                };
            }
            layout.push('#');
            values.push(value_of(&operands[start..i]));
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &operands[start..i];
            if FIXED.contains(&word) {
                layout.push_str(word);
            } else {
                layout.push(class(word));
                values.push(word.to_string());
            }
        } else {
            layout.push(c as char);
            i += 1;
        }
    }
    Text { layout, values }
}

struct Decoder {
    cs: Capstone,
    mode: Mode,
    address: u64,
    /// Words still to be tried for one line.
    left: Cell<u32>,
}

/// A line that is found takes far fewer; this is what a refusal costs.
const EFFORT: u32 = 400_000;

impl Decoder {
    fn new(mode: Mode, address: u64) -> Option<Self> {
        let (machine, thumb) = match mode {
            Mode::Arm64 => (183, false),
            Mode::Arm => (40, false),
            Mode::Thumb => (40, true),
            _ => return None,
        };
        let cs = crate::disasm::build_capstone(machine, thumb, false).ok()?;
        let left = Cell::new(u32::MAX);
        Some(Self {
            cs,
            mode,
            address,
            left,
        })
    }

    /// A Thumb instruction of 16 bits is a word below `0x10000`; one of 32 bits
    /// has its first halfword on top.
    fn bytes(&self, word: u32) -> ([u8; 4], usize) {
        if self.mode != Mode::Thumb {
            return (word.to_le_bytes(), 4);
        }
        let [a, b] = (word as u16).to_le_bytes();
        if word <= 0xffff {
            return ([a, b, 0, 0], 2);
        }
        let [c, d] = ((word >> 16) as u16).to_le_bytes();
        ([c, d, a, b], 4)
    }

    fn decode(&self, word: u32) -> Option<Text> {
        self.left.set(self.left.get().checked_sub(1)?);
        let (bytes, length) = self.bytes(word);
        let found = self
            .cs
            .disasm_count(&bytes[..length], self.address, 1)
            .ok()?;
        let insn = found.iter().next()?;
        (insn.bytes().len() == length)
            .then(|| text(insn.mnemonic().unwrap_or(""), insn.op_str().unwrap_or("")))
    }
}

/// The words the index is made from: every opcode bit, with a few choices for
/// the register fields.
fn candidates(mode: Mode) -> Box<dyn Iterator<Item = u32>> {
    match mode {
        // Bits 10 to 31, with Rn and Rd of the common forms, then the values
        // only system instructions have there, and all the hints.
        Mode::Arm64 => Box::new(
            [0x020u32, 0x3ff, 0x19f, 0x3e0, 0x05f]
                .into_iter()
                .flat_map(|low| (0..1u32 << 22).map(move |high| high << 10 | low))
                .chain((0..128).map(|hint| 0xd503_201f | hint << 5)),
        ),
        // The condition is "always" or none; bits 4 to 11 and 16 to 27. The
        // coprocessor space again with every low nibble, which is part of the
        // length of a register list.
        Mode::Arm => {
            let spread =
                |cond: u32, i: u32, fill: u32| cond << 28 | (i >> 8) << 16 | (i & 0xff) << 4 | fill;
            let common = [0x0001u32, 0x1002, 0x000d, 0xf00f, 0x0000, 0x200e, 0xf000]
                .into_iter()
                .flat_map(move |fill| {
                    [0xeu32, 0xf]
                        .into_iter()
                        .flat_map(move |cond| (0..1u32 << 20).map(move |i| spread(cond, i, fill)))
                });
            let lists = (0..16u32)
                .flat_map(move |fill| (0xc0000..0xe0000).map(move |i| spread(0xe, i, fill)));
            Box::new(common.chain(lists))
        }
        // All 16-bit ones, then 32-bit: the first halfword without its low
        // register field and the second without its lowest. Vector and floating
        // point are ARM's words with another top byte.
        _ => {
            let common = [(1u32, 2u32), (0, 0), (1, 0xd), (0xf, 0), (0xd, 0xf)]
                .into_iter()
                .flat_map(|(rn, low)| {
                    (0xe80u32..0x1000).flat_map(move |first| {
                        (0..1u32 << 12)
                            .map(move |second| (first << 4 | rn) << 16 | second << 4 | low)
                    })
                });
            let vector = candidates(Mode::Arm).filter_map(|word| {
                let top = match word >> 24 {
                    0xf2 => 0xef,
                    0xf3 => 0xff,
                    0xf4 => 0xf9,
                    top @ 0xec..=0xee => top,
                    _ => return None,
                };
                Some(word & 0x00ff_ffff | top << 24)
            });
            // The barriers and `clrex`, whose low bits are fixed otherwise.
            let barriers = 0xf3bf_8f00..=0xf3bf_8fff;
            Box::new((0..0xe800u32).chain(barriers).chain(vector).chain(common))
        }
    }
}

/// Up to this many examples of one layout; they differ in fields that one
/// example cannot reach from another.
const EXAMPLES: usize = 4;

type Index = HashMap<String, Vec<u32>>;

fn index(mode: Mode) -> Option<&'static Index> {
    static ARM64: OnceLock<Index> = OnceLock::new();
    static ARM: OnceLock<Index> = OnceLock::new();
    static THUMB: OnceLock<Index> = OnceLock::new();
    let cell = match mode {
        Mode::Arm64 => &ARM64,
        Mode::Arm => &ARM,
        Mode::Thumb => &THUMB,
        _ => return None,
    };
    Some(cell.get_or_init(|| build_index(mode)))
}

/// Words handed to one thread at a time.
const CHUNK: usize = 1 << 16;

/// The first two words of each layout in `words`, and the last two.
fn keep(index: &mut Index, layout: String, word: u32) {
    let examples = index.entry(layout).or_default();
    if examples.len() < EXAMPLES {
        examples.push(word);
    } else {
        examples[EXAMPLES - 2] = examples[EXAMPLES - 1];
        examples[EXAMPLES - 1] = word;
    }
}

/// Decoding every candidate takes seconds on one core, so it is shared out.
/// The parts are put together in order, so the index does not depend on how
/// many threads there are.
fn build_index(mode: Mode) -> Index {
    let decode_chunk = |words: Vec<u32>| {
        let mut part: Vec<(String, u32)> = Vec::new();
        let Some(decoder) = Decoder::new(mode, 0x1000) else {
            return part;
        };
        // One word of a layout in each chunk: examples far apart.
        let mut seen = HashSet::new();
        for word in words {
            if let Some(found) = decoder.decode(word) {
                if seen.insert(found.layout.clone()) {
                    part.push((found.layout, word));
                }
            }
        }
        part
    };
    let mut index = Index::new();
    let mut words = candidates(mode).peekable();
    while words.peek().is_some() {
        let batch: Vec<Vec<u32>> = (0..64)
            .map(|_| words.by_ref().take(CHUNK).collect())
            .collect();
        let parts: Vec<_> = batch.into_par_iter().map(decode_chunk).collect();
        for (layout, word) in parts.into_iter().flatten() {
            keep(&mut index, layout, word);
        }
    }
    index
}

/// No more words than this are tried for one operand.
const MOST_BITS: usize = 18;

/// Independent sets of bits that change an operand together. All the words an
/// operand can take from here are `word` with some of them flipped.
#[derive(Default, Clone)]
struct Field(Vec<u32>);

impl Field {
    /// Keep `mask` unless the sets already there make it.
    fn add(&mut self, mask: u32) {
        let rest = self.0.iter().fold(mask, |m, &b| m.min(m ^ b));
        if rest != 0 {
            self.0.push(rest);
            self.0.sort_unstable_by(|a, b| b.cmp(a));
        }
    }
}

/// `word` with the sets of `field` that `value` names flipped.
fn flipped(word: u32, field: &Field, value: u32) -> u32 {
    let flips = field
        .0
        .iter()
        .enumerate()
        .filter(|(i, _)| value >> i & 1 == 1);
    flips.fold(word, |word, (_, mask)| word ^ mask)
}

/// Note which operands each bit changes, seen from `word`. A bit that alone
/// gives another layout is tried with a second one: two fields that have to be
/// equal (`mov v1.16b, v2.16b`), or an offset the listing leaves out when zero.
/// Those pairs go apart, in `paired`: they make the sets much larger.
fn effects(
    decoder: &Decoder,
    word: u32,
    width: u32,
    current: &Text,
    single: &mut [Field],
    paired: &mut [Field],
) {
    let note = |mask: u32, fields: &mut [Field]| match decoder.decode(word ^ mask) {
        Some(other) if other.layout == current.layout => {
            for (i, field) in fields.iter_mut().enumerate() {
                if other.values[i] != current.values[i] {
                    field.add(mask);
                }
            }
            true
        }
        _ => false,
    };
    let alone: Vec<u32> = (0..width).filter(|&bit| !note(1 << bit, single)).collect();
    for &a in &alone {
        for b in (0..width).filter(|&b| b != a) {
            note(1 << a | 1 << b, paired);
        }
    }
}

/// Change `word` until it reads as `target`.
fn solve(decoder: &Decoder, mut word: u32, target: &Text) -> Option<u32> {
    let width = if decoder.mode == Mode::Thumb && word <= 0xffff {
        16
    } else {
        32
    };
    // Kept from step to step: a field can look shorter from one word than
    // from the next.
    let mut single = vec![Field::default(); target.values.len()];
    let mut paired = single.clone();
    loop {
        let current = decoder.decode(word)?;
        if current.layout != target.layout {
            return None;
        }
        let wrong: Vec<usize> = (0..target.values.len())
            .filter(|&i| current.values[i] != target.values[i])
            .collect();
        if wrong.is_empty() {
            return Some(word);
        }
        effects(decoder, word, width, &current, &mut single, &mut paired);
        let right = |found: &Text| {
            (0..target.values.len())
                .filter(|&i| found.values[i] == target.values[i])
                .count()
        };
        let matched = right(&current);
        // A word over these that keeps every operand that is right and makes
        // at least one more right.
        let better = |field: &Field| {
            if field.0.is_empty() || field.0.len() > MOST_BITS {
                return None;
            }
            (1..1u32 << field.0.len())
                .take_while(|_| decoder.left.get() > 0)
                .map(|value| flipped(word, field, value))
                .find(|&next| {
                    decoder.decode(next).is_some_and(|found| {
                        found.layout == target.layout
                            && right(&found) > matched
                            && (0..target.values.len()).all(|i| {
                                current.values[i] != target.values[i]
                                    || found.values[i] == target.values[i]
                            })
                    })
                })
        };
        // Operands that share bits, such as a lane and its register.
        let union = |sets: &[&[Field]]| {
            let mut all = Field::default();
            let masks = sets
                .iter()
                .flat_map(|set| wrong.iter().flat_map(|&i| &set[i].0));
            masks.for_each(|&m| all.add(m));
            all
        };
        word = wrong
            .iter()
            .find_map(|&i| better(&single[i]))
            .or_else(|| better(&union(&[&single])))
            .or_else(|| {
                wrong.iter().find_map(|&i| {
                    let mut both = single[i].clone();
                    paired[i].0.iter().for_each(|&m| both.add(m));
                    better(&both)
                })
            })
            .or_else(|| better(&union(&[&single, &paired])))?;
    }
}

/// ARM's conditions, by their four bits.
const CONDITIONS: [&str; 14] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
];

fn find(decoder: &Decoder, target: &Text) -> Option<u32> {
    let examples = index(decoder.mode)?.get(&target.layout)?;
    let solved = examples
        .iter()
        .find_map(|&example| solve(decoder, example, target));
    // There are few enough 16-bit Thumb words to try them all.
    solved.or_else(|| {
        (decoder.mode == Mode::Thumb && examples.iter().any(|&w| w <= 0xffff))
            .then(|| {
                // A fixed cost, whatever was spent above.
                decoder.left.set(0xe800);
                (0..0xe800).find(|&w| decoder.decode(w).as_ref() == Some(target))
            })
            .flatten()
    })
}

/// The index has ARM instructions that always run. A conditional one is the
/// same word with another condition.
fn find_conditional(
    decoder: &Decoder,
    mnemonic: &str,
    operands: &str,
    target: &Text,
) -> Option<u32> {
    let (stem, suffix) = mnemonic.split_at(mnemonic.find('.').unwrap_or(mnemonic.len()));
    CONDITIONS.iter().enumerate().find_map(|(cond, name)| {
        let plain = format!("{}{suffix}", stem.strip_suffix(name)?);
        let word = find(decoder, &text(&plain, operands))?;
        let word = word & 0x0fff_ffff | (cond as u32) << 28;
        (decoder.decode(word).as_ref() == Some(target)).then_some(word)
    })
}

/// The bytes of one line at `address`, or `None` when no instruction reads as it.
pub(super) fn encode(mode: Mode, line: &str, address: u64) -> Option<Vec<u8>> {
    let line = line.trim().to_ascii_lowercase();
    let (mnemonic, operands) = line.split_once(char::is_whitespace).unwrap_or((&line, ""));
    let operands = operands.trim();
    let target = text(mnemonic, operands);
    let decoder = Decoder::new(mode, address)?;
    decoder.left.set(EFFORT);
    let word = find(&decoder, &target).or_else(|| {
        (mode == Mode::Arm)
            .then(|| find_conditional(&decoder, mnemonic, operands, &target))
            .flatten()
    })?;
    let (bytes, length) = decoder.bytes(word);
    Some(bytes[..length].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_layout_takes_the_values_out() {
        let line = text("str", "q0, [sp, #0x10]!");
        assert_eq!(line.layout, "str q,[r,#]!");
        assert_eq!(line.values, ["q0", "sp", "16"]);
        let vector = text("add", "v1.4s, v2.4s, v3.4s");
        assert_eq!(vector.layout, "add v.4s,v.4s,v.4s");
        assert_eq!(vector.values, ["v1", "v2", "v3"]);
        assert_eq!(value_of("-0"), "0");
        assert_eq!(value_of("1.00000000"), "f1");
    }
}
