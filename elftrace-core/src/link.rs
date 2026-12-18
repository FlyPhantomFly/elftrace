//! Cross-layer link: Java `native` methods declared in an APK's DEX files and
//! the code that actually implements them in its `.so` libraries.
//!
//! The two halves are joined by the JNI naming rules: an exported symbol named
//! `Java_<mangled class>_<mangled method>[__<mangled parameters>]`, or an entry
//! in a `RegisterNatives` table, which carries the method name and signature but
//! not the class.
//!
//! Only an export resolves a method: the symbol names the class, so a match is
//! proof. A `RegisterNatives` entry with the same name and signature could belong
//! to any class, so it is reported as a candidate next to the method, never as an
//! implementation. A declared method with neither is reported as missing — the
//! implementation lives in a library the APK does not ship, or it is registered
//! at runtime from a table this scan cannot reach.

use std::collections::{BTreeMap, BTreeSet};

use crate::{apk, elf_parser::ElfContext};

/// `ACC_NATIVE` in `class_def` / `encoded_method` access flags.
const ACC_NATIVE: u32 = 0x0100;
const MAX_METHODS: usize = 50_000;
const MAX_LIBRARIES: usize = 64;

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

/// One place a declared method was found implemented.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Found {
    pub abi: String,
    pub library: String,
    /// `export` (a `Java_*` dynamic symbol) or `register_natives`.
    pub via: &'static str,
    pub symbol: String,
    pub address: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MethodLink {
    pub class: String,
    pub name: String,
    pub signature: String,
    pub found: Vec<Found>,
    /// `RegisterNatives` entries with this method's name and signature. The
    /// class is not part of such an entry, so these are candidates, not proof.
    pub registered: Vec<Found>,
    /// ABI folders this method is declared but not implemented in.
    pub missing_in: Vec<String>,
    /// Exported `Java_*` symbols this method could be, whether or not they line up
    /// exactly; empty when the method resolved.
    pub candidates: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct UndeclaredExport {
    pub abi: String,
    pub library: String,
    pub symbol: String,
    pub address: u64,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Links {
    pub dex_files: usize,
    pub declared: usize,
    /// Declared methods implemented in at least one ABI.
    pub resolved: usize,
    /// Declared methods with no implementation anywhere in the APK.
    pub unresolved: usize,
    pub abis: Vec<String>,
    pub methods: Vec<MethodLink>,
    /// Implementations no DEX in the APK declares: `Java_*` exports and
    /// `RegisterNatives` entries left over after every declared method matched.
    pub undeclared_exports: Vec<UndeclaredExport>,
    pub errors: Vec<String>,
}

/// Every string constant one DEX image holds, in table order.
pub fn dex_string_literals(bytes: &[u8]) -> Result<Vec<String>, String> {
    Dex::parse(bytes)?.string_literals()
}

/// Every `native` method declared in one DEX image.
pub fn native_methods(bytes: &[u8]) -> Result<Vec<NativeMethod>, String> {
    Dex::parse(bytes)?.native_methods()
}

// Header offsets (in bytes) of the identifier tables this reader walks.
const STRING_IDS: usize = 0x38;
const TYPE_IDS: usize = 0x40;
const PROTO_IDS: usize = 0x48;
const METHOD_IDS: usize = 0x58;
const CLASS_DEFS: usize = 0x60;
const STRING_ID_SIZE: usize = 4;
const TYPE_ID_SIZE: usize = 4;
const PROTO_ID_SIZE: usize = 12;
const METHOD_ID_SIZE: usize = 8;
const CLASS_DEF_SIZE: usize = 32;

/// A DEX read just far enough to list its declared `native` methods: the
/// string, type, proto, method and class tables plus each class's encoded
/// methods. This is the only DEX parsing the link needs, so it lives here
/// rather than in a bytecode engine.
struct Dex<'a> {
    bytes: &'a [u8],
}

impl<'a> Dex<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, String> {
        if bytes.len() < 0x70 || !bytes.starts_with(b"dex\n") {
            return Err("not a DEX image".to_string());
        }
        let dex = Dex { bytes };
        for (at, stride) in [
            (STRING_IDS, STRING_ID_SIZE),
            (TYPE_IDS, TYPE_ID_SIZE),
            (PROTO_IDS, PROTO_ID_SIZE),
            (METHOD_IDS, METHOD_ID_SIZE),
            (CLASS_DEFS, CLASS_DEF_SIZE),
        ] {
            dex.table(at, stride)?;
        }
        Ok(dex)
    }

    fn u16(&self, at: usize) -> Result<u16, String> {
        self.bytes
            .get(at..at + 2)
            .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
            .ok_or_else(|| format!("offset {at:#x} is past the end of the DEX"))
    }

    fn u32(&self, at: usize) -> Result<u32, String> {
        self.bytes
            .get(at..at + 4)
            .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            .ok_or_else(|| format!("offset {at:#x} is past the end of the DEX"))
    }

    fn uleb(&self, mut at: usize) -> Result<(u32, usize), String> {
        let mut value = 0u32;
        for shift in (0..35).step_by(7) {
            let byte = *self
                .bytes
                .get(at)
                .ok_or_else(|| format!("ULeb128 at {at:#x} runs past the end of the DEX"))?;
            value |= u32::from(byte & 0x7f) << shift;
            at += 1;
            if byte & 0x80 == 0 {
                return Ok((value, at));
            }
        }
        Err(format!("ULeb128 at {at:#x} is longer than five bytes"))
    }

    /// `(count, offset)` of one identifier table, checked against the image so
    /// a truncated file fails instead of reading past its end.
    fn table(&self, at: usize, stride: usize) -> Result<(usize, usize), String> {
        let count = self.u32(at)? as usize;
        let offset = self.u32(at + 4)? as usize;
        if count > 0 {
            offset
                .checked_add(count.saturating_mul(stride))
                .filter(|end| *end <= self.bytes.len())
                .ok_or_else(|| {
                    format!("{count} entries at {offset:#x} run past the end of the DEX")
                })?;
        }
        Ok((count, offset))
    }

    fn string(&self, index: usize) -> Result<String, String> {
        let (count, offset) = self.table(STRING_IDS, STRING_ID_SIZE)?;
        if index >= count {
            return Err(format!(
                "string index {index} is past the {count} the DEX declares"
            ));
        }
        let start = self.u32(offset + index * STRING_ID_SIZE)? as usize;
        let (_, mut at) = self.uleb(start)?;
        let mut units = Vec::new();
        loop {
            let byte = *self
                .bytes
                .get(at)
                .ok_or_else(|| format!("string at {start:#x} has no NUL terminator"))?;
            if byte == 0 {
                return Ok(String::from_utf16_lossy(&units));
            }
            let (unit, next) = self.mutf8_unit(at)?;
            units.push(unit);
            at = next;
        }
    }

    /// Every string the image holds, in table order.
    fn string_literals(&self) -> Result<Vec<String>, String> {
        let (count, _) = self.table(STRING_IDS, STRING_ID_SIZE)?;
        (0..count).map(|index| self.string(index)).collect()
    }

    /// One MUTF-8 code unit, the 1-3 byte form DEX string data uses (a NUL is
    /// written `c0 80`, and surrogates are stored one unit each).
    fn mutf8_unit(&self, at: usize) -> Result<(u16, usize), String> {
        let cut = |at: usize| format!("MUTF-8 at {at:#x} is cut short");
        let invalid = |at: usize| format!("MUTF-8 is malformed at {at:#x}");
        let first = self.bytes[at];
        match first {
            0x01..=0x7f => Ok((u16::from(first), at + 1)),
            0xc0..=0xdf => {
                let second = *self.bytes.get(at + 1).ok_or_else(|| cut(at))?;
                if second & 0xc0 != 0x80 {
                    return Err(invalid(at + 1));
                }
                Ok((
                    ((u16::from(first) & 0x1f) << 6) | u16::from(second & 0x3f),
                    at + 2,
                ))
            }
            0xe0..=0xef => {
                let second = *self.bytes.get(at + 1).ok_or_else(|| cut(at))?;
                let third = *self.bytes.get(at + 2).ok_or_else(|| cut(at))?;
                if second & 0xc0 != 0x80 || third & 0xc0 != 0x80 {
                    return Err(invalid(at + 1));
                }
                Ok((
                    ((u16::from(first) & 0x0f) << 12)
                        | ((u16::from(second) & 0x3f) << 6)
                        | u16::from(third & 0x3f),
                    at + 3,
                ))
            }
            _ => Err(invalid(at)),
        }
    }

    fn type_name(&self, index: usize) -> Result<String, String> {
        let (count, offset) = self.table(TYPE_IDS, TYPE_ID_SIZE)?;
        if index >= count {
            return Err(format!(
                "type index {index} is past the {count} the DEX declares"
            ));
        }
        self.string(self.u32(offset + index * TYPE_ID_SIZE)? as usize)
    }

    /// Parameter and return type descriptors of one prototype.
    fn proto(&self, index: usize) -> Result<(Vec<String>, String), String> {
        let (count, offset) = self.table(PROTO_IDS, PROTO_ID_SIZE)?;
        if index >= count {
            return Err(format!(
                "proto index {index} is past the {count} the DEX declares"
            ));
        }
        let at = offset + index * PROTO_ID_SIZE;
        let return_type = self.type_name(self.u32(at + 4)? as usize)?;
        let parameters_at = self.u32(at + 8)? as usize;
        let mut parameters = Vec::new();
        if parameters_at != 0 {
            for entry in 0..self.u32(parameters_at)? {
                let type_index = self.u16(parameters_at + 4 + entry as usize * 2)?;
                parameters.push(self.type_name(type_index as usize)?);
            }
        }
        Ok((parameters, return_type))
    }

    fn native_methods(&self) -> Result<Vec<NativeMethod>, String> {
        let (class_count, class_offset) = self.table(CLASS_DEFS, CLASS_DEF_SIZE)?;
        let (method_count, method_offset) = self.table(METHOD_IDS, METHOD_ID_SIZE)?;
        let mut out = Vec::new();
        for index in 0..class_count {
            let class = class_offset + index * CLASS_DEF_SIZE;
            let descriptor = self.type_name(self.u32(class)? as usize)?;
            let class_data = self.u32(class + 24)? as usize;
            if class_data == 0 {
                continue;
            }
            let (static_fields, at) = self.uleb(class_data)?;
            let (instance_fields, at) = self.uleb(at)?;
            let (direct, at) = self.uleb(at)?;
            let (virtual_methods, mut at) = self.uleb(at)?;
            let fields = u64::from(static_fields) + u64::from(instance_fields);
            for _ in 0..fields {
                let (_, next) = self.uleb(at)?;
                let (_, next) = self.uleb(next)?;
                at = next;
            }
            for count in [direct, virtual_methods] {
                let mut method = 0u32;
                for _ in 0..count {
                    let (difference, next) = self.uleb(at)?;
                    let (access_flags, next) = self.uleb(next)?;
                    let (_, next) = self.uleb(next)?;
                    at = next;
                    method = method.wrapping_add(difference);
                    if access_flags & ACC_NATIVE == 0 {
                        continue;
                    }
                    let id = method as usize;
                    if id >= method_count {
                        return Err(format!(
                            "class {descriptor} names method {id}, past the {method_count} the DEX declares"
                        ));
                    }
                    let at = method_offset + id * METHOD_ID_SIZE;
                    let (parameters, return_type) = self.proto(self.u16(at + 2)? as usize)?;
                    out.push(NativeMethod {
                        class: descriptor.clone(),
                        name: self.string(self.u32(at + 4)? as usize)?,
                        signature: jni_signature(&parameters, &return_type),
                    });
                    if out.len() >= MAX_METHODS {
                        return Ok(out);
                    }
                }
            }
        }
        Ok(out)
    }
}

/// `(params)return` from DEX type descriptors, which are already in JNI form.
pub fn jni_signature(parameters: &[String], return_type: &str) -> String {
    let mut out = String::from("(");
    for parameter in parameters {
        out.push_str(parameter);
    }
    out.push(')');
    out.push_str(return_type);
    out
}

/// The JNI mangling rule (`CheckJNI`'s `MangleForJni`): `.` and `/` become `_`,
/// `_` becomes `_1`, `;` `_2`, `[` `_3`, and every other non-alphanumeric
/// character its UTF-16 code unit as `_0xxxx`.
pub fn jni_mangle(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 8);
    for unit in name.encode_utf16() {
        match unit {
            0x002E | 0x002F => out.push('_'),
            0x005F => out.push_str("_1"),
            0x003B => out.push_str("_2"),
            0x005B => out.push_str("_3"),
            0x0030..=0x0039 | 0x0041..=0x005A | 0x0061..=0x007A => out.push(unit as u8 as char),
            _ => out.push_str(&format!("_0{unit:04x}")),
        }
    }
    out
}

/// `com/example/Foo$Bar` for a descriptor `Lcom/example/Foo$Bar;`.
pub fn class_binary_name(descriptor: &str) -> String {
    let inner = descriptor
        .strip_prefix('L')
        .and_then(|d| d.strip_suffix(';'))
        .unwrap_or(descriptor);
    inner.replace('.', "/")
}

/// Every symbol name that can implement this method: the short form (used when
/// the method name is not overloaded) and the long form, which appends `__` and
/// the escaped **parameter** descriptors only — no parentheses, no separators,
/// no return type: `(ILjava/lang/String;)V` becomes `__ILjava_lang_String_2`.
pub fn jni_symbols(method: &NativeMethod) -> Vec<String> {
    let base = format!(
        "Java_{}_{}",
        jni_mangle(&class_binary_name(&method.class)),
        jni_mangle(&method.name)
    );
    let params = match method.signature.split_once(')') {
        Some((params, _ret)) => params.trim_start_matches('('),
        None => method.signature.as_str(),
    };
    let long = format!("{base}__{}", jni_mangle(params));
    vec![long, base]
}

/// What a library exposes to the Java side.
#[derive(Debug, Default, Clone)]
struct LibJni {
    /// `Java_*` dynamic symbols: (address, name).
    exports: Vec<(u64, String)>,
    /// `RegisterNatives` entries: (address, method name, signature).
    registered: Vec<(u64, String, String)>,
}

fn read_library(name: &str, bytes: Vec<u8>) -> Result<LibJni, String> {
    let ctx = ElfContext::from_bytes(bytes).map_err(|e| format!("{name}: {e}"))?;
    let mut out = LibJni::default();
    for (address, sym) in &ctx.syms_map {
        if let Some(method) = sym.sym.strip_suffix(" [Dynamic JNI]") {
            out.registered.push((
                *address,
                method.to_string(),
                sym.json.clone().unwrap_or_default(),
            ));
        } else if sym.sym.starts_with("Java_") && *address != 0 {
            out.exports.push((*address, sym.sym.clone()));
        }
    }
    out.exports.sort();
    out.registered.sort();
    Ok(out)
}

/// Link every `native` method in an APK to the library code implementing it.
pub fn links(bytes: &[u8]) -> Result<Links, String> {
    let package = apk::open("<memory>", bytes)?;
    let mut report = Links::default();

    let mut declared: Vec<NativeMethod> = Vec::new();
    for entry in package.entries.iter().filter(|e| e.kind == "dex") {
        report.dex_files += 1;
        match apk::extract(bytes, entry).map_err(|e| e.to_string()) {
            Ok(data) => match native_methods(&data) {
                Ok(mut methods) => declared.append(&mut methods),
                Err(e) => report.errors.push(format!("{}: {e}", entry.name)),
            },
            Err(e) => report.errors.push(format!("{}: {e}", entry.name)),
        }
    }
    declared
        .sort_by(|a, b| (&a.class, &a.name, &a.signature).cmp(&(&b.class, &b.name, &b.signature)));
    declared.dedup();
    report.declared = declared.len();

    let abis: Vec<String> = package.abis.clone();
    report.abis = package.abis.clone();

    // abi -> library name -> what it exposes
    let mut libraries: BTreeMap<String, Vec<(String, LibJni)>> = BTreeMap::new();
    for entry in package
        .entries
        .iter()
        .filter(|e| e.kind == "native")
        .take(MAX_LIBRARIES)
    {
        let abi = apk::abi_of(&entry.name).unwrap_or_default();
        let short = entry
            .name
            .rsplit('/')
            .next()
            .unwrap_or(&entry.name)
            .to_string();
        match apk::extract(bytes, entry).map_err(|e| e.to_string()) {
            Ok(data) => match read_library(&short, data) {
                Ok(jni) => libraries.entry(abi).or_default().push((short, jni)),
                Err(e) => report.errors.push(e),
            },
            Err(e) => report.errors.push(format!("{}: {e}", entry.name)),
        }
    }
    for libs in libraries.values_mut() {
        libs.sort_by(|a, b| a.0.cmp(&b.0));
    }

    type Used = BTreeMap<(String, String, String), ()>;
    let mut used: Used = BTreeMap::new();
    let mut methods = Vec::with_capacity(declared.len());
    for method in &declared {
        let (found, missing_in, registered) = match_method(method, &abis, &libraries, &mut used);
        let candidates = if found.is_empty() {
            near_misses(method, &libraries)
        } else {
            Vec::new()
        };
        if !found.is_empty() {
            report.resolved += 1;
        }
        methods.push(MethodLink {
            class: method.class.clone(),
            name: method.name.clone(),
            signature: method.signature.clone(),
            found,
            registered,
            missing_in,
            candidates,
        });
    }
    report.unresolved = report.declared - report.resolved;
    report.methods = methods;

    let declared_pairs: BTreeSet<(String, String)> = declared
        .iter()
        .map(|m| (m.name.clone(), m.signature.clone()))
        .collect();
    for (abi, libs) in &libraries {
        for (library, jni) in libs {
            for (address, symbol) in &jni.exports {
                if used.contains_key(&(abi.clone(), library.clone(), symbol.clone())) {
                    continue;
                }
                report.undeclared_exports.push(UndeclaredExport {
                    abi: abi.clone(),
                    library: library.clone(),
                    symbol: symbol.clone(),
                    address: *address,
                });
            }
            for (address, name, signature) in &jni.registered {
                // Reported only when it cannot even be a class-less match for a
                // declared method: those already appear as `registered`.
                if declared_pairs.contains(&(name.clone(), signature.clone())) {
                    continue;
                }
                let symbol = format!("{name}{signature}");
                report.undeclared_exports.push(UndeclaredExport {
                    abi: abi.clone(),
                    library: library.clone(),
                    symbol,
                    address: *address,
                });
            }
        }
    }

    Ok(report)
}

/// The report as JSON, filtered for a caller (the MCP tool and the app screen
/// share this so they never disagree). `truncated` says the limit cut methods.
pub fn report_json(
    bytes: &[u8],
    filter: Option<&str>,
    missing_only: bool,
    limit: usize,
) -> Result<serde_json::Value, String> {
    let mut report = links(bytes)?;
    if let Some(needle) = filter.map(|f| f.to_lowercase()).filter(|f| !f.is_empty()) {
        report.methods.retain(|m| {
            m.class.to_lowercase().contains(&needle) || m.name.to_lowercase().contains(&needle)
        });
    }
    if missing_only {
        report.methods.retain(|m| !m.missing_in.is_empty());
    }
    let truncated = report.methods.len() > limit;
    report.methods.truncate(limit);
    let mut value = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    if let Some(object) = value.as_object_mut() {
        object.insert("truncated".into(), serde_json::Value::Bool(truncated));
    }
    Ok(value)
}

/// The app's Native Links sheet: the counts, the ABIs and one flat row per
/// implementation, keyed by the names the Kotlin model reads. An unresolved
/// method still gets a row (`kind` = `unresolved`) so the sheet can say it is
/// declared but missing rather than silently dropping it.
pub fn apk_native_links(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let report = links(bytes)?;
    Ok(serde_json::json!({
        "dex_files": report.dex_files,
        "declared": report.declared,
        "resolved": report.resolved,
        "unresolved": report.unresolved,
        "abis": report.abis,
        "links": native_link_rows(&report),
        "errors": report.errors,
    }))
}

/// Flattens a [`Links`] report into rows. One row per
/// `(method, abi, library, address)`: a `RegisterNatives` candidate at the same
/// address as a proven export is dropped, since `found` is the stronger claim.
pub fn native_link_rows(report: &Links) -> Vec<serde_json::Value> {
    let mut rows = Vec::new();
    for method in &report.methods {
        let class_name = class_binary_name(&method.class);
        let mut seen: Vec<(String, String, u64)> = Vec::new();
        for implementation in method.found.iter().chain(method.registered.iter()) {
            let key = (
                implementation.abi.clone(),
                implementation.library.clone(),
                implementation.address,
            );
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            rows.push(serde_json::json!({
                "class_name": class_name,
                "method_name": method.name,
                "signature": method.signature,
                "abi": implementation.abi,
                "library": implementation.library,
                "address": implementation.address,
                "kind": implementation.via,
                "symbol": implementation.symbol,
            }));
        }
        if seen.is_empty() {
            rows.push(serde_json::json!({
                "class_name": class_name,
                "method_name": method.name,
                "signature": method.signature,
                "abi": "",
                "library": "",
                "address": 0,
                "kind": "unresolved",
                "symbol": "",
            }));
        }
    }
    rows
}

type Libraries = BTreeMap<String, Vec<(String, LibJni)>>;

/// Where one declared method is implemented, per ABI, the ABIs it is not, and
/// any `RegisterNatives` entry with its name and signature (class unknown, so a
/// candidate rather than a match).
fn match_method(
    method: &NativeMethod,
    abis: &[String],
    libraries: &Libraries,
    used: &mut BTreeMap<(String, String, String), ()>,
) -> (Vec<Found>, Vec<String>, Vec<Found>) {
    let symbols = jni_symbols(method);
    let mut found = Vec::new();
    let mut missing_in = Vec::new();
    let mut registered = Vec::new();
    for abi in abis {
        let mut hit: Option<Found> = None;
        if let Some(libs) = libraries.get(abi) {
            'exports: for (library, jni) in libs {
                for (address, symbol) in &jni.exports {
                    if symbols.iter().any(|candidate| candidate == symbol) {
                        hit = Some(Found {
                            abi: abi.clone(),
                            library: library.clone(),
                            via: "export",
                            symbol: symbol.clone(),
                            address: *address,
                        });
                        used.insert((abi.clone(), library.clone(), symbol.clone()), ());
                        break 'exports;
                    }
                }
            }
            if hit.is_none() {
                // A RegisterNatives entry carries the method name and signature
                // but not the class, so the same (name, signature) can belong to
                // any class. These are reported as candidates, never as proof.
                for (library, jni) in libs {
                    for (address, name, signature) in &jni.registered {
                        if name == &method.name && signature == &method.signature {
                            registered.push(Found {
                                abi: abi.clone(),
                                library: library.clone(),
                                via: "register_natives",
                                symbol: format!("{name}{signature}"),
                                address: *address,
                            });
                        }
                    }
                }
            }
        }
        match hit {
            Some(here) => found.push(here),
            None => missing_in.push(abi.clone()),
        }
    }
    (found, missing_in, registered)
}

/// Exported symbols that look like this method's but do not match it exactly —
/// usually the same name with a different signature (an overload the DEX lost)
/// or a `RegisterNatives`-only implementation without its table.
fn near_misses(method: &NativeMethod, libraries: &Libraries) -> Vec<String> {
    let base = jni_symbols(method)[1].clone();
    let prefix = format!("{base}__");
    let mut available: Vec<String> = Vec::new();
    for libs in libraries.values() {
        for (_, jni) in libs {
            for (_, symbol) in &jni.exports {
                if symbol == &base || symbol.starts_with(&prefix) {
                    available.push(symbol.clone());
                }
            }
        }
    }
    available.sort();
    available.dedup();
    available
}

#[cfg(test)]
mod tests {
    use super::*;

    fn method() -> NativeMethod {
        NativeMethod {
            class: "Lcom/example/Foo;".into(),
            name: "bar".into(),
            signature: "(I)V".into(),
        }
    }

    fn lib(exports: &[(&str, u64)], registered: &[(&str, &str, u64)]) -> LibJni {
        LibJni {
            exports: exports.iter().map(|(s, a)| (*a, s.to_string())).collect(),
            registered: registered
                .iter()
                .map(|(n, s, a)| (*a, n.to_string(), s.to_string()))
                .collect(),
        }
    }

    fn one(libraries: &[(&str, LibJni)]) -> Libraries {
        let mut map: Libraries = BTreeMap::new();
        map.insert(
            "arm64-v8a".to_string(),
            libraries
                .iter()
                .map(|(n, j)| (n.to_string(), j.clone()))
                .collect(),
        );
        map
    }

    #[test]
    fn mangles_the_jni_way() {
        assert_eq!(jni_mangle("com/example/Foo"), "com_example_Foo");
        assert_eq!(
            jni_mangle("com/example/Foo$Bar"),
            "com_example_Foo_00024Bar"
        );
        assert_eq!(jni_mangle("a_b"), "a_1b");
        assert_eq!(
            jni_mangle("Landroid/content/Context;"),
            "Landroid_content_Context_2"
        );
        assert_eq!(jni_mangle("[[I"), "_3_3I");
        assert_eq!(jni_mangle("é"), "_000e9");
    }

    #[test]
    fn builds_short_and_long_symbols() {
        assert_eq!(
            jni_symbols(&method()),
            vec![
                "Java_com_example_Foo_bar__I".to_string(),
                "Java_com_example_Foo_bar".to_string()
            ]
        );
        assert_eq!(class_binary_name("Lcom/example/Foo;"), "com/example/Foo");
        assert_eq!(
            jni_signature(&["I".into(), "Ljava/lang/String;".into()], "J"),
            "(ILjava/lang/String;)J"
        );
    }

    #[test]
    fn an_export_resolves_the_method() {
        let libs = one(&[(
            "libfoo.so",
            lib(&[("Java_com_example_Foo_bar", 0x1000)], &[]),
        )]);
        let mut used = BTreeMap::new();
        let (found, missing, _) = match_method(&method(), &["arm64-v8a".into()], &libs, &mut used);
        assert_eq!(missing, Vec::<String>::new());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].via, "export");
        assert_eq!(found[0].address, 0x1000);
        assert_eq!(found[0].library, "libfoo.so");
        assert_eq!(used.len(), 1);
    }

    #[test]
    fn the_signed_long_form_also_resolves() {
        let libs = one(&[(
            "libfoo.so",
            lib(&[("Java_com_example_Foo_bar__I", 0x2000)], &[]),
        )]);
        let mut used = BTreeMap::new();
        let (found, missing, _) = match_method(&method(), &["arm64-v8a".into()], &libs, &mut used);
        assert_eq!(missing, Vec::<String>::new());
        assert_eq!(found[0].address, 0x2000);
    }

    #[test]
    fn a_register_natives_entry_is_a_candidate_not_a_match() {
        // The entry has no class, so it cannot prove this class implements it.
        let libs = one(&[("libfoo.so", lib(&[], &[("bar", "(I)V", 0x3000)]))]);
        let mut used = BTreeMap::new();
        let (found, missing, registered) =
            match_method(&method(), &["arm64-v8a".into()], &libs, &mut used);
        assert!(found.is_empty());
        assert_eq!(missing, vec!["arm64-v8a".to_string()]);
        assert_eq!(registered.len(), 1);
        assert_eq!(registered[0].via, "register_natives");
        assert_eq!(registered[0].address, 0x3000);
    }

    #[test]
    fn a_different_signature_is_not_a_registered_candidate() {
        let libs = one(&[("libfoo.so", lib(&[], &[("bar", "(J)V", 0x3000)]))]);
        let mut used = BTreeMap::new();
        let (found, missing, registered) =
            match_method(&method(), &["arm64-v8a".into()], &libs, &mut used);
        assert!(found.is_empty());
        assert!(registered.is_empty());
        assert_eq!(missing, vec!["arm64-v8a".to_string()]);
    }

    #[test]
    fn near_misses_are_reported_but_not_matched() {
        let libs = one(&[(
            "libfoo.so",
            lib(
                &[("Java_com_example_Foo_bar__ILjava_lang_String_2V", 0x4000)],
                &[],
            ),
        )]);
        let mut used = BTreeMap::new();
        let (found, _, _) = match_method(&method(), &["arm64-v8a".into()], &libs, &mut used);
        assert!(found.is_empty());
        assert_eq!(
            near_misses(&method(), &libs),
            vec!["Java_com_example_Foo_bar__ILjava_lang_String_2V".to_string()]
        );
    }

    #[test]
    fn an_abi_without_the_library_is_reported_missing() {
        let libs = one(&[(
            "libfoo.so",
            lib(&[("Java_com_example_Foo_bar", 0x1000)], &[]),
        )]);
        let mut used = BTreeMap::new();
        let abis = vec!["arm64-v8a".to_string(), "armeabi-v7a".to_string()];
        let (found, missing, _) = match_method(&method(), &abis, &libs, &mut used);
        assert_eq!(found.len(), 1);
        assert_eq!(missing, vec!["armeabi-v7a".to_string()]);
    }
}
