//! DEX images: identifier tables, class outlines, Dalvik disassembly and
//! references.
//!
//! This is a reader, not a decompiler. It answers what a review of an APK's
//! Java side asks next to its native code: which classes and methods exist,
//! what a method does instruction by instruction, and who uses a string,
//! method, field or type. Every count, index and offset comes from the file,
//! so each is checked against the image before use.

use std::collections::HashSet;

/// `ACC_NATIVE` in `class_def` / `encoded_method` access flags.
const ACC_NATIVE: u32 = 0x0100;
/// Native methods one image may report to the JNI link.
const MAX_NATIVE_METHODS: usize = 50_000;
/// The most parameters a prototype can have: a call passes at most 255
/// registers, so a longer list is damage or a trap.
const MAX_PARAMETERS: usize = 255;
/// Interfaces and members read for one class; real classes stay far below.
const MAX_INTERFACES: usize = 1024;
const MAX_MEMBERS: usize = 65_536;

/// A `native` method declared in a DEX: the class descriptor as the DEX writes
/// it (`Lcom/example/Foo;`), the method name and its JNI signature.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct NativeMethod {
    pub class: String,
    pub name: String,
    /// JNI signature such as `(ILjava/lang/String;)J` — the DEX parameter
    /// descriptors concatenated plus the return descriptor.
    pub signature: String,
}

/// One class as `class_defs` declares it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Class {
    /// Descriptor, `Lcom/example/Foo;`.
    pub class: String,
    pub access: String,
    pub superclass: Option<String>,
    pub interfaces: Vec<String>,
    pub source_file: Option<String>,
    pub fields: usize,
    pub methods: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Field {
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub access: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Method {
    pub name: String,
    pub signature: String,
    pub access: String,
    /// Bytes of bytecode; 0 for an abstract or native method.
    pub code_bytes: usize,
    #[serde(skip)]
    pub index: u32,
    #[serde(skip)]
    pub code_offset: usize,
}

/// One Dalvik instruction or payload.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Instruction {
    /// Offset from the method's first instruction, in 16-bit code units: the
    /// unit branch targets and `dexdump` use.
    pub offset: usize,
    pub mnemonic: String,
    pub operands: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Body {
    pub registers: u16,
    pub parameters: u16,
    pub instructions: Vec<Instruction>,
    /// Try ranges as `0x0000..0x0010 -> Ljava/io/IOException; 0x0014`.
    pub handlers: Vec<String>,
    /// Why the walk stopped before the end of the code, when it did.
    pub error: Option<String>,
}

/// What [`Dex::references`] looks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    String,
    Type,
    Field,
    Method,
}

/// One instruction that uses the searched item.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Reference {
    pub class: String,
    pub method: String,
    pub signature: String,
    /// Code-unit offset, as [`Instruction::offset`].
    pub offset: usize,
    pub mnemonic: String,
    /// The item used: the string's text or the full member name.
    pub target: String,
}

/// Every string constant one DEX image holds, in table order.
pub fn string_literals(bytes: &[u8]) -> Result<Vec<String>, String> {
    let dex = Dex::parse(bytes)?;
    (0..dex.strings.count)
        .map(|index| dex.string(index))
        .collect()
}

/// Every `native` method declared in one DEX image.
pub fn native_methods(bytes: &[u8]) -> Result<Vec<NativeMethod>, String> {
    let dex = Dex::parse(bytes)?;
    let mut out = Vec::new();
    for index in 0..dex.class_count() {
        let def = dex.class_def(index)?;
        for member in dex.members(&def)?.methods {
            if member.access & ACC_NATIVE == 0 {
                continue;
            }
            let (_, name, signature) = dex.method(member.index as usize)?;
            out.push(NativeMethod {
                class: def.descriptor.clone(),
                name,
                signature,
            });
            if out.len() >= MAX_NATIVE_METHODS {
                return Ok(out);
            }
        }
    }
    Ok(out)
}

/// `(checksum, signature)`: whether the header's Adler-32 and SHA-1 match the
/// image. Android refuses a wrong checksum; a wrong signature alone means the
/// file was edited by something that did not recompute it.
pub fn integrity(bytes: &[u8]) -> Option<(bool, bool)> {
    use sha1::Digest;
    if bytes.len() < 0x70 || !bytes.starts_with(b"dex\n") {
        return None;
    }
    let size = u32::from_le_bytes(bytes[0x20..0x24].try_into().ok()?) as usize;
    let image = bytes.get(..size).filter(|image| image.len() >= 0x70)?;
    let stored = u32::from_le_bytes(image[8..12].try_into().ok()?);
    Some((
        adler32(&image[12..]) == stored,
        sha1::Sha1::digest(&image[32..])[..] == image[12..32],
    ))
}

pub(crate) fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    // 5552 is the most bytes that cannot overflow the sums before a reduction.
    for chunk in data.chunks(5552) {
        for byte in chunk {
            a += u32::from(*byte);
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

/// A class name in any common spelling, as a descriptor: `com.example.Foo`,
/// `com/example/Foo` and `Lcom/example/Foo;` all name the same class.
pub fn descriptor(name: &str) -> String {
    let name = name.trim();
    if name.starts_with('[') || (name.starts_with('L') && name.ends_with(';')) {
        return name.to_string();
    }
    format!("L{};", name.replace('.', "/"))
}

/// `(params)return` from DEX type descriptors, which are already in JNI form.
pub fn jni_signature(parameters: &[String], return_type: &str) -> String {
    format!("({}){return_type}", parameters.concat())
}

fn access_text(flags: u32, method: bool) -> String {
    let words: [(u32, &str); 17] = [
        (0x1, "public"),
        (0x2, "private"),
        (0x4, "protected"),
        (0x8, "static"),
        (0x10, "final"),
        (0x20, if method { "synchronized" } else { "" }),
        (0x40, if method { "bridge" } else { "volatile" }),
        (0x80, if method { "varargs" } else { "transient" }),
        (0x100, "native"),
        (0x200, "interface"),
        (0x400, "abstract"),
        (0x800, "strictfp"),
        (0x1000, "synthetic"),
        (0x2000, "annotation"),
        (0x4000, "enum"),
        (0x1_0000, "constructor"),
        (0x2_0000, "synchronized"),
    ];
    let mut out: Vec<&str> = Vec::new();
    for (bit, word) in words {
        if flags & bit != 0 && !word.is_empty() && !out.contains(&word) {
            out.push(word);
        }
    }
    out.join(" ")
}

/// One identifier table: how many records and where they start.
#[derive(Clone, Copy)]
struct TableRef {
    count: usize,
    offset: usize,
}

struct ClassDef {
    descriptor: String,
    access: u32,
    superclass: Option<String>,
    interfaces_at: usize,
    source_file: Option<String>,
    data_at: usize,
}

struct Member {
    index: u32,
    access: u32,
    code_at: usize,
}

#[derive(Default)]
struct Members {
    fields: Vec<Member>,
    methods: Vec<Member>,
}

/// The code of one method, before decoding.
/// The instructions of a code item, as [`Dex::layout`] finds them.
pub(crate) struct Layout {
    /// Byte offset of the first instruction in the image.
    pub start: usize,
    pub registers: u16,
    /// `(offset, units, opcode)`; a payload has opcode 0.
    pub instructions: Vec<(usize, usize, u8)>,
    /// Units that a jump, a switch case, a try range or a handler names.
    pub targets: Vec<i64>,
}

struct Code {
    registers: u16,
    parameters: u16,
    tries: usize,
    /// Byte range of the instructions.
    start: usize,
    units: usize,
}

/// A parsed DEX header with its tables checked against the image.
pub struct Dex<'a> {
    bytes: &'a [u8],
    strings: TableRef,
    types: TableRef,
    protos: TableRef,
    fields: TableRef,
    methods: TableRef,
    classes: TableRef,
}

impl<'a> Dex<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, String> {
        if bytes.len() < 0x70 || !bytes.starts_with(b"dex\n") {
            return Err("not a DEX image".to_string());
        }
        // `(count, offset)` of one identifier table, checked against the image
        // so a truncated file fails instead of reading past its end.
        let table = |at: usize, stride: usize| -> Result<TableRef, String> {
            let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
            let (count, offset) = (word(at) as usize, word(at + 4) as usize);
            if count > 0 {
                offset
                    .checked_add(count.saturating_mul(stride))
                    .filter(|end| *end <= bytes.len())
                    .ok_or_else(|| {
                        format!("{count} entries at {offset:#x} run past the end of the DEX")
                    })?;
            }
            Ok(TableRef { count, offset })
        };
        Ok(Dex {
            bytes,
            strings: table(0x38, 4)?,
            types: table(0x40, 4)?,
            protos: table(0x48, 12)?,
            fields: table(0x50, 8)?,
            methods: table(0x58, 8)?,
            classes: table(0x60, 32)?,
        })
    }

    pub fn class_count(&self) -> usize {
        self.classes.count
    }

    pub fn string_count(&self) -> usize {
        self.strings.count
    }

    fn u16(&self, at: usize) -> Result<u16, String> {
        at.checked_add(2)
            .and_then(|end| self.bytes.get(at..end))
            .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
            .ok_or_else(|| format!("offset {at:#x} is past the end of the DEX"))
    }

    fn u32(&self, at: usize) -> Result<u32, String> {
        at.checked_add(4)
            .and_then(|end| self.bytes.get(at..end))
            .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            .ok_or_else(|| format!("offset {at:#x} is past the end of the DEX"))
    }

    fn uleb(&self, mut at: usize) -> Result<(u32, usize), String> {
        let start = at;
        let mut value = 0u32;
        for shift in (0..35).step_by(7) {
            let byte = *self
                .bytes
                .get(at)
                .ok_or_else(|| format!("ULeb128 at {start:#x} runs past the end of the DEX"))?;
            value |= u32::from(byte & 0x7f) << shift;
            at += 1;
            if byte & 0x80 == 0 {
                return Ok((value, at));
            }
        }
        Err(format!("ULeb128 at {start:#x} is longer than five bytes"))
    }

    fn sleb(&self, at: usize) -> Result<(i32, usize), String> {
        let (value, next) = self.uleb(at)?;
        let bits = 7 * (next - at) as u32;
        let shift = 32u32.saturating_sub(bits);
        Ok((((value << shift) as i32) >> shift, next))
    }

    /// The file offset of record `index` in a table.
    fn record(
        &self,
        table: TableRef,
        stride: usize,
        index: usize,
        kind: &str,
    ) -> Result<usize, String> {
        if index >= table.count {
            return Err(format!(
                "{kind} index {index} is past the {} the DEX declares",
                table.count
            ));
        }
        Ok(table.offset + index * stride)
    }

    /// One string constant. DEX stores MUTF-8 (a NUL is `c0 80`, surrogates
    /// are stored one unit each); a malformed byte becomes U+FFFD, as it does
    /// not stop the runtime from using the rest of the table either.
    pub fn string(&self, index: usize) -> Result<String, String> {
        let start = self.u32(self.record(self.strings, 4, index, "string")?)? as usize;
        let (_, at) = self.uleb(start)?;
        let rest = self.bytes.get(at..).unwrap_or_default();
        let end = rest
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| format!("string at {start:#x} has no NUL terminator"))?;
        let data = &rest[..end];
        if data.is_ascii() {
            return Ok(String::from_utf8_lossy(data).into_owned());
        }
        let continuation = |at: usize| {
            data.get(at)
                .filter(|byte| **byte & 0xc0 == 0x80)
                .map(|byte| u16::from(byte & 0x3f))
        };
        let mut units: Vec<u16> = Vec::with_capacity(data.len());
        let mut at = 0;
        while at < data.len() {
            let first = data[at];
            let (unit, len) = match first {
                0x01..=0x7f => (Some(u16::from(first)), 1),
                0xc0..=0xdf => (
                    continuation(at + 1).map(|low| (u16::from(first & 0x1f) << 6) | low),
                    2,
                ),
                0xe0..=0xef => (
                    continuation(at + 1)
                        .zip(continuation(at + 2))
                        .map(|(mid, low)| (u16::from(first & 0x0f) << 12) | (mid << 6) | low),
                    3,
                ),
                _ => (None, 1),
            };
            units.push(unit.unwrap_or(0xFFFD));
            at += if unit.is_some() { len } else { 1 };
        }
        Ok(String::from_utf16_lossy(&units))
    }

    pub fn type_name(&self, index: usize) -> Result<String, String> {
        self.string(self.u32(self.record(self.types, 4, index, "type")?)? as usize)
    }

    fn type_list(&self, at: usize, limit: usize) -> Result<Vec<String>, String> {
        if at == 0 {
            return Ok(Vec::new());
        }
        let count = self.u32(at)? as usize;
        if count > limit {
            return Err(format!("the type list at {at:#x} claims {count} entries"));
        }
        (0..count)
            .map(|entry| self.type_name(self.u16(at + 4 + entry * 2)? as usize))
            .collect()
    }

    /// The JNI signature of one prototype.
    fn proto(&self, index: usize) -> Result<String, String> {
        let at = self.record(self.protos, 12, index, "proto")?;
        let return_type = self.type_name(self.u32(at + 4)? as usize)?;
        let parameters = self.type_list(self.u32(at + 8)? as usize, MAX_PARAMETERS)?;
        Ok(jni_signature(&parameters, &return_type))
    }

    /// `(class, name, signature)` of one method id.
    fn method(&self, index: usize) -> Result<(String, String, String), String> {
        let at = self.record(self.methods, 8, index, "method")?;
        Ok((
            self.type_name(self.u16(at)? as usize)?,
            self.string(self.u32(at + 4)? as usize)?,
            self.proto(self.u16(at + 2)? as usize)?,
        ))
    }

    /// `(class, name, type)` of one field id.
    fn field(&self, index: usize) -> Result<(String, String, String), String> {
        let at = self.record(self.fields, 8, index, "field")?;
        Ok((
            self.type_name(self.u16(at)? as usize)?,
            self.string(self.u32(at + 4)? as usize)?,
            self.type_name(self.u16(at + 2)? as usize)?,
        ))
    }

    fn class_def(&self, index: usize) -> Result<ClassDef, String> {
        let at = self.record(self.classes, 32, index, "class")?;
        let optional = |value: u32| (value != u32::MAX).then_some(value as usize);
        Ok(ClassDef {
            descriptor: self.type_name(self.u32(at)? as usize)?,
            access: self.u32(at + 4)?,
            superclass: optional(self.u32(at + 8)?).and_then(|i| self.type_name(i).ok()),
            interfaces_at: self.u32(at + 12)? as usize,
            source_file: optional(self.u32(at + 16)?)
                .and_then(|i| self.string(i).ok())
                .filter(|name| !name.is_empty()),
            data_at: self.u32(at + 24)? as usize,
        })
    }

    fn members(&self, def: &ClassDef) -> Result<Members, String> {
        let mut out = Members::default();
        if def.data_at == 0 {
            return Ok(out);
        }
        let (static_fields, at) = self.uleb(def.data_at)?;
        let (instance_fields, at) = self.uleb(at)?;
        let (direct, at) = self.uleb(at)?;
        let (virtual_methods, mut at) = self.uleb(at)?;
        let counts = [static_fields, instance_fields, direct, virtual_methods];
        if counts.iter().any(|count| *count as usize > MAX_MEMBERS) {
            return Err(format!(
                "class {} claims more members than a DEX can name",
                def.descriptor
            ));
        }
        for (group, count) in counts.into_iter().enumerate() {
            let mut index = 0u32;
            for _ in 0..count {
                let (difference, next) = self.uleb(at)?;
                let (access, next) = self.uleb(next)?;
                index = index.wrapping_add(difference);
                let (code, next) = if group < 2 {
                    (0, next)
                } else {
                    self.uleb(next)?
                };
                at = next;
                let member = Member {
                    index,
                    access,
                    code_at: code as usize,
                };
                if group < 2 {
                    out.fields.push(member);
                } else {
                    out.methods.push(member);
                }
            }
        }
        Ok(out)
    }

    /// The outline row of one class.
    pub fn class(&self, index: usize) -> Result<Class, String> {
        let def = self.class_def(index)?;
        let members = self.members(&def)?;
        Ok(Class {
            access: access_text(def.access, false),
            interfaces: self
                .type_list(def.interfaces_at, MAX_INTERFACES)
                .unwrap_or_default(),
            fields: members.fields.len(),
            methods: members.methods.len(),
            class: def.descriptor,
            superclass: def.superclass,
            source_file: def.source_file,
        })
    }

    /// The descriptor of one class, without reading its members.
    pub fn class_name(&self, index: usize) -> Result<String, String> {
        let at = self.record(self.classes, 32, index, "class")?;
        self.type_name(self.u32(at)? as usize)
    }

    /// Every field and method of one class.
    pub fn outline(&self, index: usize) -> Result<(Vec<Field>, Vec<Method>), String> {
        let members = self.members(&self.class_def(index)?)?;
        let fields = members
            .fields
            .iter()
            .map(|member| {
                let (_, name, type_name) = self.field(member.index as usize)?;
                Ok(Field {
                    name,
                    type_name,
                    access: access_text(member.access, false),
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let methods = members
            .methods
            .iter()
            .map(|member| {
                let (_, name, signature) = self.method(member.index as usize)?;
                Ok(Method {
                    name,
                    signature,
                    access: access_text(member.access, true),
                    code_bytes: match member.code_at {
                        0 => 0,
                        at => self.code(at).map(|code| code.units * 2).unwrap_or(0),
                    },
                    index: member.index,
                    code_offset: member.code_at,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok((fields, methods))
    }

    fn code(&self, at: usize) -> Result<Code, String> {
        let units = self.u32(at + 12)? as usize;
        let start = at + 16;
        units
            .checked_mul(2)
            .and_then(|len| start.checked_add(len))
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| format!("the code at {at:#x} runs past the end of the DEX"))?;
        Ok(Code {
            registers: self.u16(at)?,
            parameters: self.u16(at + 2)?,
            tries: self.u16(at + 6)? as usize,
            start,
            units,
        })
    }

    /// Where the instructions of the code item at `code_offset` start and end,
    /// for [`crate::dex_patch`]: every instruction's offset, length and
    /// opcode, and each unit some jump, switch case, try range or handler
    /// points at.
    pub(crate) fn layout(&self, code_offset: usize) -> Result<Layout, String> {
        let code = self.code(code_offset)?;
        let mut out = Layout {
            start: code.start,
            registers: code.registers,
            instructions: Vec::new(),
            targets: Vec::new(),
        };
        let signed16 = |unit: u16| i64::from(unit as i16);
        let mut at = 0;
        while at < code.units {
            let step = self.decode(&code, at)?;
            let first = self.unit(&code, at)?;
            let opcode = if step.format == Format::Payload {
                0
            } else {
                first as u8
            };
            let relative = match step.format {
                Format::F10t => Some(i64::from((first >> 8) as u8 as i8)),
                Format::F20t | Format::F21t | Format::F22t => {
                    Some(signed16(self.unit(&code, at + 1)?))
                }
                Format::F30t => Some(i64::from(self.unit32(&code, at + 1)? as i32)),
                Format::F31t => {
                    let payload = at as i64 + i64::from(self.unit32(&code, at + 1)? as i32);
                    out.targets.push(payload);
                    if opcode == 0x2b || opcode == 0x2c {
                        out.targets.extend(
                            self.switch_targets(&code, payload, opcode == 0x2b)?
                                .into_iter()
                                .map(|t| at as i64 + t),
                        );
                    }
                    None
                }
                _ => None,
            };
            if let Some(relative) = relative {
                out.targets.push(at as i64 + relative);
            }
            out.instructions.push((at, step.units, opcode));
            at += step.units;
        }
        // Try ranges and their handlers, which also start and end on instructions.
        let tries_at = code.start + (code.units + code.units % 2) * 2;
        let lists_at = tries_at + code.tries * 8;
        for index in 0..code.tries {
            let entry = tries_at + index * 8;
            let start = self.u32(entry)?;
            out.targets.push(i64::from(start));
            out.targets
                .push(i64::from(start) + i64::from(self.u16(entry + 4)?));
            let (size, mut next) = self.sleb(lists_at + self.u16(entry + 6)? as usize)?;
            for _ in 0..size.unsigned_abs().min(1024) {
                let (_, after_type) = self.uleb(next)?;
                let (address, after) = self.uleb(after_type)?;
                out.targets.push(address as i64);
                next = after;
            }
            if size <= 0 {
                out.targets.push(self.uleb(next)?.0 as i64);
            }
        }
        Ok(out)
    }

    /// Case targets of a switch payload, relative to the switch.
    fn switch_targets(&self, code: &Code, payload: i64, packed: bool) -> Result<Vec<i64>, String> {
        let at = usize::try_from(payload)
            .map_err(|_| "a switch points before the method".to_string())?;
        let size = self.unit(code, at + 1)? as usize;
        let first = if packed { at + 4 } else { at + 2 + size * 2 };
        (0..size.min(65536))
            .map(|i| Ok(i64::from(self.unit32(code, first + i * 2)? as i32)))
            .collect()
    }

    /// The index of a string with exactly this text, if the DEX has one.
    pub(crate) fn find_string(&self, text: &str) -> Option<usize> {
        (0..self.strings.count).find(|&i| self.string(i).is_ok_and(|s| s == text))
    }

    /// Disassemble the code item at `code_offset` (see [`Method`]).
    pub fn disassemble(&self, code_offset: usize) -> Result<Body, String> {
        let code = self.code(code_offset)?;
        let mut body = Body {
            registers: code.registers,
            parameters: code.parameters,
            instructions: Vec::new(),
            handlers: self.handlers(&code).unwrap_or_default(),
            error: None,
        };
        let mut at = 0;
        while at < code.units {
            match self.decode(&code, at) {
                Ok(step) => {
                    body.instructions.push(Instruction {
                        offset: at,
                        mnemonic: step.mnemonic.to_string(),
                        operands: self.operands(&code, at, &step),
                    });
                    at += step.units;
                }
                Err(error) => {
                    body.error = Some(format!("{error}; the rest was not decoded"));
                    break;
                }
            }
        }
        Ok(body)
    }

    fn handlers(&self, code: &Code) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        // Tries are 4-byte aligned after the instructions.
        let tries_at = code.start + (code.units + code.units % 2) * 2;
        let lists_at = tries_at + code.tries * 8;
        for index in 0..code.tries {
            let at = tries_at + index * 8;
            let start = self.u32(at)?;
            let end = start.wrapping_add(u32::from(self.u16(at + 4)?));
            let (size, mut at) = self.sleb(lists_at + self.u16(at + 6)? as usize)?;
            let mut targets = Vec::new();
            for _ in 0..size.unsigned_abs().min(1024) {
                let (kind, next) = self.uleb(at)?;
                let (address, next) = self.uleb(next)?;
                at = next;
                targets.push(format!("{} {address:#06x}", self.type_name(kind as usize)?));
            }
            if size <= 0 {
                let (address, _) = self.uleb(at)?;
                targets.push(format!("any {address:#06x}"));
            }
            out.push(format!(
                "{start:#06x}..{end:#06x} -> {}",
                targets.join(", ")
            ));
        }
        Ok(out)
    }

    /// One code unit of a method, `None` past its end.
    fn unit(&self, code: &Code, at: usize) -> Result<u16, String> {
        if at >= code.units {
            return Err(format!("the instruction at {at:#06x} is cut short"));
        }
        self.u16(code.start + at * 2)
    }

    fn unit32(&self, code: &Code, at: usize) -> Result<u32, String> {
        Ok(u32::from(self.unit(code, at)?) | u32::from(self.unit(code, at + 1)?) << 16)
    }

    fn decode(&self, code: &Code, at: usize) -> Result<Step, String> {
        let first = self.unit(code, at)?;
        // A `nop` with a non-zero high byte marks a data payload.
        let payload = match first {
            0x0100 => Some((
                "packed-switch-payload",
                4 + self.unit(code, at + 1)? as usize * 2,
            )),
            0x0200 => Some((
                "sparse-switch-payload",
                2 + self.unit(code, at + 1)? as usize * 4,
            )),
            0x0300 => {
                let bytes =
                    u64::from(self.unit(code, at + 1)?) * u64::from(self.unit32(code, at + 2)?);
                Some((
                    "array-payload",
                    usize::try_from(4 + bytes.div_ceil(2)).unwrap_or(usize::MAX),
                ))
            }
            _ => None,
        };
        let step = match payload {
            Some((mnemonic, units)) => Step {
                mnemonic,
                format: Format::Payload,
                units,
                index: Index::None,
            },
            None => {
                let (mnemonic, format, index) = opcode(first as u8)
                    .ok_or_else(|| format!("unknown opcode {:#04x} at {at:#06x}", first as u8))?;
                Step {
                    mnemonic,
                    format,
                    units: format.units(),
                    index,
                }
            }
        };
        if step.units > code.units - at {
            return Err(format!("the instruction at {at:#06x} is cut short"));
        }
        Ok(step)
    }

    /// The pool index an instruction carries, for [`Dex::references`].
    fn index_of(&self, code: &Code, at: usize, step: &Step) -> Option<u32> {
        match step.format {
            Format::F31c => self.unit32(code, at + 1).ok(),
            Format::F21c
            | Format::F22c
            | Format::F35c
            | Format::F3rc
            | Format::F45cc
            | Format::F4rcc => self.unit(code, at + 1).ok().map(u32::from),
            _ => None,
        }
    }

    fn index_text(&self, index: Index, value: u32) -> String {
        let value = value as usize;
        let text = match index {
            Index::String => self.string(value).map(|text| format!("{text:?}")),
            Index::Type => self.type_name(value),
            Index::Field => self
                .field(value)
                .map(|(class, name, kind)| format!("{class}->{name}:{kind}")),
            Index::Method => self
                .method(value)
                .map(|(class, name, signature)| format!("{class}->{name}{signature}")),
            Index::Proto => self.proto(value),
            Index::CallSite => Ok(format!("call_site@{value}")),
            Index::Handle => Ok(format!("method_handle@{value}")),
            Index::None => Ok(String::new()),
        };
        text.unwrap_or_else(|error| format!("<{error}>"))
    }

    fn operands(&self, code: &Code, at: usize, step: &Step) -> String {
        let unit = |index: usize| self.unit(code, at + index).unwrap_or(0);
        let wide = |index: usize| self.unit32(code, at + index).unwrap_or(0);
        let locals = u32::from(code.registers.saturating_sub(code.parameters));
        let v = |register: u32| {
            if register >= locals {
                format!("p{}", register - locals)
            } else {
                format!("v{register}")
            }
        };
        let jump = |delta: i32| format!("{:#06x}", (at as i64 + i64::from(delta)).max(0));
        let first = unit(0);
        let high = u32::from(first >> 8);
        let (a, b) = (u32::from(first >> 8 & 0xf), u32::from(first >> 12));
        let second = unit(1);
        let list = |count: u32| {
            let packed = unit(2);
            let registers: Vec<String> = (0..count.min(5))
                .map(|index| match index {
                    4 => v(a),
                    _ => v(u32::from(packed >> (index * 4) & 0xf)),
                })
                .collect();
            format!("{{{}}}", registers.join(", "))
        };
        let range = || {
            let start = u32::from(unit(2));
            match high {
                0 => "{}".to_string(),
                1 => format!("{{{}}}", v(start)),
                count => format!("{{{} .. {}}}", v(start), v(start + count - 1)),
            }
        };
        let indexed = |value: u32| self.index_text(step.index, value);
        match step.format {
            Format::F10x => String::new(),
            Format::F12x => format!("{}, {}", v(a), v(b)),
            Format::F11n => format!("{}, {}", v(a), (first as i16) >> 12),
            Format::F11x => v(high),
            Format::F10t => jump(i32::from((first >> 8) as i8)),
            Format::F20t => jump(i32::from(second as i16)),
            Format::F30t => jump(wide(1) as i32),
            Format::F22x => format!("{}, {}", v(high), v(second.into())),
            Format::F32x => format!("{}, {}", v(second.into()), v(unit(2).into())),
            Format::F21t => format!("{}, {}", v(high), jump(i32::from(second as i16))),
            Format::F22t => format!("{}, {}, {}", v(a), v(b), jump(i32::from(second as i16))),
            Format::F21s => format!("{}, {}", v(high), second as i16),
            Format::F21h => {
                let value = if step.mnemonic == "const-wide/high16" {
                    i64::from(second as i16) << 48
                } else {
                    i64::from(i32::from(second as i16) << 16)
                };
                format!("{}, {value}", v(high))
            }
            Format::F31i => format!("{}, {}", v(high), wide(1) as i32),
            Format::F51l => format!(
                "{}, {}",
                v(high),
                (u64::from(wide(1)) | u64::from(wide(3)) << 32) as i64
            ),
            Format::F31t => format!("{}, {}", v(high), self.payload(code, at, wide(1) as i32)),
            Format::F23x => format!(
                "{}, {}, {}",
                v(high),
                v(u32::from(second & 0xff)),
                v(u32::from(second >> 8))
            ),
            Format::F22b => format!(
                "{}, {}, {}",
                v(high),
                v(u32::from(second & 0xff)),
                (second >> 8) as i8
            ),
            Format::F22s => format!("{}, {}, {}", v(a), v(b), second as i16),
            Format::F21c => format!("{}, {}", v(high), indexed(second.into())),
            Format::F31c => format!("{}, {}", v(high), indexed(wide(1))),
            Format::F22c => format!("{}, {}, {}", v(a), v(b), indexed(second.into())),
            Format::F35c => format!("{}, {}", list(b), indexed(second.into())),
            Format::F3rc => format!("{}, {}", range(), indexed(second.into())),
            Format::F45cc => format!(
                "{}, {}, {}",
                list(b),
                indexed(second.into()),
                self.index_text(Index::Proto, unit(3).into())
            ),
            Format::F4rcc => format!(
                "{}, {}, {}",
                range(),
                indexed(second.into()),
                self.index_text(Index::Proto, unit(3).into())
            ),
            Format::Payload => format!("{} code units", step.units),
        }
    }

    /// What a `*-switch` or `fill-array-data` payload holds: the case table,
    /// with targets relative to the switch itself.
    fn payload(&self, code: &Code, at: usize, delta: i32) -> String {
        /// Cases written out per switch; the payload can hold 65,535.
        const SHOWN: usize = 64;
        let Ok(target) = usize::try_from(at as i64 + i64::from(delta)) else {
            return "<payload before the method>".to_string();
        };
        let cases = || -> Result<String, String> {
            let count = self.unit(code, target + 1)? as usize;
            let kind = self.unit(code, target)?;
            let mut out = Vec::new();
            for index in 0..count.min(SHOWN) {
                let (key, offset) = match kind {
                    0x0100 => (
                        (self.unit32(code, target + 2)? as i32).wrapping_add(index as i32),
                        self.unit32(code, target + 4 + index * 2)?,
                    ),
                    0x0200 => (
                        self.unit32(code, target + 2 + index * 2)? as i32,
                        self.unit32(code, target + 2 + (count + index) * 2)?,
                    ),
                    0x0300 => {
                        return Ok(format!(
                            "{target:#06x} ({} elements of {count} bytes)",
                            self.unit32(code, target + 2)?
                        ))
                    }
                    _ => return Err("no payload".to_string()),
                };
                let destination = (at as i64 + i64::from(offset as i32)).max(0);
                out.push(format!("{key}: {destination:#06x}"));
            }
            if count > SHOWN {
                out.push(format!("... {} more", count - SHOWN));
            }
            Ok(format!("{target:#06x} {{{}}}", out.join(", ")))
        };
        cases().unwrap_or_else(|_| format!("{target:#06x} <bad payload>"))
    }

    /// The pool indices whose text `matches`, for one kind of target.
    fn matching(&self, target: Target, matches: &dyn Fn(&str) -> bool) -> HashSet<u32> {
        let (count, index) = match target {
            Target::String => (self.strings.count, Index::String),
            Target::Type => (self.types.count, Index::Type),
            Target::Field => (self.fields.count, Index::Field),
            Target::Method => (self.methods.count, Index::Method),
        };
        (0..count as u32)
            .filter(|value| match index {
                // Match the text itself, not its quoted form.
                Index::String => self
                    .string(*value as usize)
                    .is_ok_and(|text| matches(&text)),
                _ => matches(&self.index_text(index, *value)),
            })
            .collect()
    }

    /// Every instruction that uses an item whose text `matches`: a string's
    /// value, a type descriptor, `Lcls;->field:Type` or `Lcls;->method(args)ret`.
    /// `found` gets each reference; returning `false` stops the scan.
    pub fn references(
        &self,
        target: Target,
        matches: &dyn Fn(&str) -> bool,
        found: &mut dyn FnMut(Reference) -> bool,
    ) -> Result<(), String> {
        let wanted = self.matching(target, matches);
        if wanted.is_empty() {
            return Ok(());
        }
        let kind = match target {
            Target::String => Index::String,
            Target::Type => Index::Type,
            Target::Field => Index::Field,
            Target::Method => Index::Method,
        };
        for class in 0..self.classes.count {
            if class.is_multiple_of(256) {
                crate::request::check()?;
                crate::request::progress(
                    class as u64,
                    self.classes.count as u64,
                    "searching bytecode",
                );
            }
            // One damaged class costs its own rows, not the whole answer.
            let Ok(members) = self.class_def(class).and_then(|def| self.members(&def)) else {
                continue;
            };
            for member in members.methods {
                if member.code_at == 0 {
                    continue;
                }
                let Ok(code) = self.code(member.code_at) else {
                    continue;
                };
                let mut at = 0;
                while at < code.units {
                    let Ok(step) = self.decode(&code, at) else {
                        break;
                    };
                    if step.index == kind {
                        if let Some(value) = self
                            .index_of(&code, at, &step)
                            .filter(|value| wanted.contains(value))
                        {
                            let (class, method, signature) =
                                self.method(member.index as usize).unwrap_or_else(|error| {
                                    (format!("<{error}>"), String::new(), String::new())
                                });
                            let go_on = found(Reference {
                                class,
                                method,
                                signature,
                                offset: at,
                                mnemonic: step.mnemonic.to_string(),
                                target: match target {
                                    Target::String => {
                                        self.string(value as usize).unwrap_or_default()
                                    }
                                    _ => self.index_text(kind, value),
                                },
                            });
                            if !go_on {
                                return Ok(());
                            }
                        }
                    }
                    at += step.units;
                }
            }
        }
        Ok(())
    }
}

/// A decoded instruction's shape; its operands are read from the code.
struct Step {
    mnemonic: &'static str,
    format: Format,
    units: usize,
    index: Index,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Index {
    None,
    String,
    Type,
    Field,
    Method,
    Proto,
    CallSite,
    Handle,
}

/// Dalvik instruction formats, named as the bytecode specification does: the
/// first digit is the length in code units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    F10x,
    F12x,
    F11n,
    F11x,
    F10t,
    F20t,
    F22x,
    F21t,
    F21s,
    F21h,
    F21c,
    F23x,
    F22b,
    F22t,
    F22s,
    F22c,
    F30t,
    F32x,
    F31i,
    F31t,
    F31c,
    F35c,
    F3rc,
    F45cc,
    F4rcc,
    F51l,
    Payload,
}

impl Format {
    fn units(self) -> usize {
        use Format::*;
        match self {
            F10x | F12x | F11n | F11x | F10t => 1,
            F20t | F22x | F21t | F21s | F21h | F21c | F23x | F22b | F22t | F22s | F22c => 2,
            F30t | F32x | F31i | F31t | F31c | F35c | F3rc => 3,
            F45cc | F4rcc => 4,
            F51l => 5,
            Payload => 1,
        }
    }
}

/// Name, format and pool of one opcode; `None` for the values the
/// specification leaves unused.
fn opcode(op: u8) -> Option<(&'static str, Format, Index)> {
    use Format::*;
    const MOVES: [&str; 18] = [
        "nop",
        "move",
        "move/from16",
        "move/16",
        "move-wide",
        "move-wide/from16",
        "move-wide/16",
        "move-object",
        "move-object/from16",
        "move-object/16",
        "move-result",
        "move-result-wide",
        "move-result-object",
        "move-exception",
        "return-void",
        "return",
        "return-wide",
        "return-object",
    ];
    const BRANCHES: [&str; 12] = [
        "if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le", "if-eqz", "if-nez", "if-ltz",
        "if-gez", "if-gtz", "if-lez",
    ];
    const ARRAYS: [&str; 14] = [
        "aget",
        "aget-wide",
        "aget-object",
        "aget-boolean",
        "aget-byte",
        "aget-char",
        "aget-short",
        "aput",
        "aput-wide",
        "aput-object",
        "aput-boolean",
        "aput-byte",
        "aput-char",
        "aput-short",
    ];
    const FIELDS: [&str; 28] = [
        "iget",
        "iget-wide",
        "iget-object",
        "iget-boolean",
        "iget-byte",
        "iget-char",
        "iget-short",
        "iput",
        "iput-wide",
        "iput-object",
        "iput-boolean",
        "iput-byte",
        "iput-char",
        "iput-short",
        "sget",
        "sget-wide",
        "sget-object",
        "sget-boolean",
        "sget-byte",
        "sget-char",
        "sget-short",
        "sput",
        "sput-wide",
        "sput-object",
        "sput-boolean",
        "sput-byte",
        "sput-char",
        "sput-short",
    ];
    const INVOKES: [&str; 11] = [
        "invoke-virtual",
        "invoke-super",
        "invoke-direct",
        "invoke-static",
        "invoke-interface",
        "",
        "invoke-virtual/range",
        "invoke-super/range",
        "invoke-direct/range",
        "invoke-static/range",
        "invoke-interface/range",
    ];
    const UNARY: [&str; 21] = [
        "neg-int",
        "not-int",
        "neg-long",
        "not-long",
        "neg-float",
        "neg-double",
        "int-to-long",
        "int-to-float",
        "int-to-double",
        "long-to-int",
        "long-to-float",
        "long-to-double",
        "float-to-int",
        "float-to-long",
        "float-to-double",
        "double-to-int",
        "double-to-long",
        "double-to-float",
        "int-to-byte",
        "int-to-char",
        "int-to-short",
    ];
    const BINARY: [&str; 32] = [
        "add-int",
        "sub-int",
        "mul-int",
        "div-int",
        "rem-int",
        "and-int",
        "or-int",
        "xor-int",
        "shl-int",
        "shr-int",
        "ushr-int",
        "add-long",
        "sub-long",
        "mul-long",
        "div-long",
        "rem-long",
        "and-long",
        "or-long",
        "xor-long",
        "shl-long",
        "shr-long",
        "ushr-long",
        "add-float",
        "sub-float",
        "mul-float",
        "div-float",
        "rem-float",
        "add-double",
        "sub-double",
        "mul-double",
        "div-double",
        "rem-double",
    ];
    const BINARY_2ADDR: [&str; 32] = [
        "add-int/2addr",
        "sub-int/2addr",
        "mul-int/2addr",
        "div-int/2addr",
        "rem-int/2addr",
        "and-int/2addr",
        "or-int/2addr",
        "xor-int/2addr",
        "shl-int/2addr",
        "shr-int/2addr",
        "ushr-int/2addr",
        "add-long/2addr",
        "sub-long/2addr",
        "mul-long/2addr",
        "div-long/2addr",
        "rem-long/2addr",
        "and-long/2addr",
        "or-long/2addr",
        "xor-long/2addr",
        "shl-long/2addr",
        "shr-long/2addr",
        "ushr-long/2addr",
        "add-float/2addr",
        "sub-float/2addr",
        "mul-float/2addr",
        "div-float/2addr",
        "rem-float/2addr",
        "add-double/2addr",
        "sub-double/2addr",
        "mul-double/2addr",
        "div-double/2addr",
        "rem-double/2addr",
    ];
    const LITERAL: [&str; 19] = [
        "add-int/lit16",
        "rsub-int",
        "mul-int/lit16",
        "div-int/lit16",
        "rem-int/lit16",
        "and-int/lit16",
        "or-int/lit16",
        "xor-int/lit16",
        "add-int/lit8",
        "rsub-int/lit8",
        "mul-int/lit8",
        "div-int/lit8",
        "rem-int/lit8",
        "and-int/lit8",
        "or-int/lit8",
        "xor-int/lit8",
        "shl-int/lit8",
        "shr-int/lit8",
        "ushr-int/lit8",
    ];
    let from = |table: &[&'static str], base: u8| table[(op - base) as usize];
    let plain = |name: &'static str, format: Format| Some((name, format, Index::None));
    match op {
        0x00 | 0x0e => plain(from(&MOVES, 0), F10x),
        0x01 | 0x04 | 0x07 => plain(from(&MOVES, 0), F12x),
        0x02 | 0x05 | 0x08 => plain(from(&MOVES, 0), F22x),
        0x03 | 0x06 | 0x09 => plain(from(&MOVES, 0), F32x),
        0x0a..=0x11 => plain(from(&MOVES, 0), F11x),
        0x12 => plain("const/4", F11n),
        0x13 => plain("const/16", F21s),
        0x14 => plain("const", F31i),
        0x15 => plain("const/high16", F21h),
        0x16 => plain("const-wide/16", F21s),
        0x17 => plain("const-wide/32", F31i),
        0x18 => plain("const-wide", F51l),
        0x19 => plain("const-wide/high16", F21h),
        0x1a => Some(("const-string", F21c, Index::String)),
        0x1b => Some(("const-string/jumbo", F31c, Index::String)),
        0x1c => Some(("const-class", F21c, Index::Type)),
        0x1d => plain("monitor-enter", F11x),
        0x1e => plain("monitor-exit", F11x),
        0x1f => Some(("check-cast", F21c, Index::Type)),
        0x20 => Some(("instance-of", F22c, Index::Type)),
        0x21 => plain("array-length", F12x),
        0x22 => Some(("new-instance", F21c, Index::Type)),
        0x23 => Some(("new-array", F22c, Index::Type)),
        0x24 => Some(("filled-new-array", F35c, Index::Type)),
        0x25 => Some(("filled-new-array/range", F3rc, Index::Type)),
        0x26 => plain("fill-array-data", F31t),
        0x27 => plain("throw", F11x),
        0x28 => plain("goto", F10t),
        0x29 => plain("goto/16", F20t),
        0x2a => plain("goto/32", F30t),
        0x2b => plain("packed-switch", F31t),
        0x2c => plain("sparse-switch", F31t),
        0x2d => plain("cmpl-float", F23x),
        0x2e => plain("cmpg-float", F23x),
        0x2f => plain("cmpl-double", F23x),
        0x30 => plain("cmpg-double", F23x),
        0x31 => plain("cmp-long", F23x),
        0x32..=0x37 => plain(from(&BRANCHES, 0x32), F22t),
        0x38..=0x3d => plain(from(&BRANCHES, 0x32), F21t),
        0x44..=0x51 => plain(from(&ARRAYS, 0x44), F23x),
        0x52..=0x5f => Some((from(&FIELDS, 0x52), F22c, Index::Field)),
        0x60..=0x6d => Some((from(&FIELDS, 0x52), F21c, Index::Field)),
        0x6e..=0x72 => Some((from(&INVOKES, 0x6e), F35c, Index::Method)),
        0x74..=0x78 => Some((from(&INVOKES, 0x6e), F3rc, Index::Method)),
        0x7b..=0x8f => plain(from(&UNARY, 0x7b), F12x),
        0x90..=0xaf => plain(from(&BINARY, 0x90), F23x),
        0xb0..=0xcf => plain(from(&BINARY_2ADDR, 0xb0), F12x),
        0xd0..=0xd7 => plain(from(&LITERAL, 0xd0), F22s),
        0xd8..=0xe2 => plain(from(&LITERAL, 0xd0), F22b),
        0xfa => Some(("invoke-polymorphic", F45cc, Index::Method)),
        0xfb => Some(("invoke-polymorphic/range", F4rcc, Index::Method)),
        0xfc => Some(("invoke-custom", F35c, Index::CallSite)),
        0xfd => Some(("invoke-custom/range", F3rc, Index::CallSite)),
        0xfe => Some(("const-method-handle", F21c, Index::Handle)),
        0xff => Some(("const-method-type", F21c, Index::Proto)),
        _ => None,
    }
}
