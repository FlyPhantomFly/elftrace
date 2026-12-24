use crate::elf_parser::ElfContext;
use crate::model::SymsDTO;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

const IL2CPP_METADATA_MAGIC: u32 = 0xFAB11BAF;

/// Largest unpacked `script.json`. That of a big game is about 100 MB.
const MAX_SCRIPT: u64 = 512 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Il2CppMethodScript {
    #[serde(alias = "Address", alias = "address")]
    pub address: u64,
    #[serde(alias = "Name", alias = "name")]
    pub name: String,
    #[serde(alias = "Signature", alias = "signature", default)]
    pub signature: String,
}

#[derive(Debug, Clone, Deserialize)]
struct Il2CppScriptWrapper {
    #[serde(alias = "ScriptMethod", alias = "scriptMethod", default)]
    script_method: Vec<Il2CppMethodScript>,
}

/// Parses Il2CppDumper's `script.json` (both top-level array and `{ "ScriptMethod": [...] }` object)
/// and injects all C# methods directly into the ELF symbol table. The file may be gzipped, as
/// the app keeps it.
pub fn load_script_json(ctx: &mut ElfContext, json_path: &str) -> Result<usize, String> {
    let content = read_script(Path::new(json_path), MAX_SCRIPT)?;

    let methods: Vec<Il2CppMethodScript> = if let Ok(arr) = serde_json::from_str(&content) {
        arr
    } else {
        let wrapper: Il2CppScriptWrapper = serde_json::from_str(&content)
            .map_err(|e| format!("Failed to parse script.json: {}", e))?;
        wrapper.script_method
    };

    let mut count = 0;
    for m in methods {
        if m.address != 0 && !m.name.is_empty() {
            count += 1;
            let clean_addr = m.address & !1;
            let (cls, meth) = parse_cs_method(&m.name);
            // Merge rather than overwrite: a real .dynsym / PLT entry may already
            // live at this address (e.g. a JNI export). We only enrich an entry
            // that is missing a demangled name; never clobber the original symbol.
            use std::collections::btree_map::Entry;
            match ctx.syms_map.entry(clean_addr) {
                Entry::Occupied(mut e) => {
                    let existing = e.get_mut();
                    if existing.demangled.is_none() {
                        existing.demangled = Some(m.name.clone());
                    }
                    if existing.jni_method.is_none() {
                        existing.jni_method = meth;
                        existing.jni_class = cls;
                    }
                    if existing.json.is_none() && !m.signature.is_empty() {
                        existing.json = Some(m.signature);
                    }
                }
                Entry::Vacant(v) => {
                    v.insert(SymsDTO {
                        sym: m.name.clone(),
                        value: clean_addr,
                        size: 0,
                        thumb: (m.address & 1) != 0,
                        demangled: Some(m.name.clone()),
                        jni_class: cls,
                        jni_method: meth,
                        json: if !m.signature.is_empty() {
                            Some(m.signature)
                        } else {
                            None
                        },
                    });
                }
            }
        }
    }

    // Symbols were injected into syms_map; drop the memoized ElfInfo and the
    // enclosing-symbol index so the refreshed UI sees the new C# method names.
    if count > 0 {
        ctx.invalidate_symbol_caches();
    }

    Ok(count)
}

/// The text of a plain or gzipped script of at most `limit` bytes.
fn read_script(path: &Path, limit: u64) -> Result<String, String> {
    let fail = |e: std::io::Error| format!("Failed to read script.json: {e}");
    let mut file = BufReader::new(fs::File::open(path).map_err(fail)?);
    let packed = file.fill_buf().map_err(fail)?.starts_with(&[0x1F, 0x8B]);
    let mut text = String::new();
    if packed {
        flate2::bufread::GzDecoder::new(file)
            .take(limit + 1)
            .read_to_string(&mut text)
    } else {
        file.take(limit + 1).read_to_string(&mut text)
    }
    .map_err(fail)?;
    if text.len() as u64 > limit {
        return Err("script.json is too large".to_string());
    }
    Ok(text)
}

/// Validates a Unity `global-metadata.dat` file.
///
/// The full metadata format requires the paired `script.json` from Il2CppDumper to map
/// C# method names to ELF addresses. Without the script, this function can only confirm
/// the file is a well-formed metadata blob — it cannot inject symbols into the ELF.
///
/// Returns:
///   Ok(0)  — file is valid but no symbols were injected (expected)
///   Err(_) — file is malformed or has wrong magic
pub fn load_global_metadata(_ctx: &mut ElfContext, dat_path: &str) -> Result<usize, String> {
    let data = fs::read(Path::new(dat_path))
        .map_err(|e| format!("Failed to read global-metadata.dat: {}", e))?;

    if data.len() < 32 {
        return Err("global-metadata.dat is too small".to_string());
    }

    let magic = u32::from_le_bytes(data[0..4].try_into().unwrap());
    if magic != IL2CPP_METADATA_MAGIC {
        return Err(format!(
            "Invalid metadata magic: 0x{:08X} (expected 0xFAB11BAF)",
            magic
        ));
    }

    // File is a valid metadata blob, but we cannot recover C# method names from it alone.
    // The symbol injection path is load_script_json(). Return 0 to signal "validated, no
    // symbols added" so the UI does not show a misleading success count.
    Ok(0)
}

/// The class and method of a C# method name. Il2CppDumper writes
/// `Namespace.Class$$Method`; other tools use `::` or a dot, where the last one
/// separates the method (`System.String.Concat`, `System.Object..ctor`).
fn parse_cs_method(full_name: &str) -> (Option<String>, Option<String>) {
    let split = full_name
        .split_once("$$")
        .or_else(|| full_name.rsplit_once("::"))
        .or_else(|| match full_name.strip_suffix("..ctor") {
            Some(class) => Some((class, ".ctor")),
            None => full_name.rsplit_once('.'),
        });
    match split {
        Some((class, method)) => (Some(class.to_string()), Some(method.to_string())),
        None => (None, Some(full_name.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gzipped_script_names_the_same_methods() {
        let script = r#"{"ScriptMethod":[{"Address":4660,"Name":"Game.Player$$Jump"}]}"#;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, script.as_bytes()).unwrap();
        let packed = gz.finish().unwrap();
        let dir = std::env::temp_dir();
        let library = format!(
            "{}/tests/fixtures/jni_sample.so",
            env!("CARGO_MANIFEST_DIR")
        );
        for (kind, bytes) in [("plain", script.as_bytes()), ("gzip", &packed)] {
            let file = dir.join(format!("elftrace_script_{}_{kind}", std::process::id()));
            fs::write(&file, bytes).unwrap();
            let mut ctx = ElfContext::open(&library).unwrap();
            let count = load_script_json(&mut ctx, file.to_str().unwrap());
            let too_large = read_script(&file, 20);
            fs::remove_file(&file).unwrap();
            assert_eq!(count, Ok(1), "{kind}");
            assert_eq!(ctx.syms_map[&0x1234].sym, "Game.Player$$Jump", "{kind}");
            assert!(too_large.is_err(), "{kind}");
        }
    }

    #[test]
    fn a_method_name_is_split_from_its_whole_class_name() {
        for (name, class, method) in [
            ("System.String$$Concat", Some("System.String"), "Concat"),
            ("Game.Player$$.ctor", Some("Game.Player"), ".ctor"),
            ("Game.Player::Jump", Some("Game.Player"), "Jump"),
            ("System.String.Concat", Some("System.String"), "Concat"),
            ("System.Object..ctor", Some("System.Object"), ".ctor"),
            ("Main", None, "Main"),
        ] {
            let (got_class, got_method) = parse_cs_method(name);
            assert_eq!(got_class.as_deref(), class, "{name}");
            assert_eq!(got_method.as_deref(), Some(method), "{name}");
        }
    }
}
