#![allow(clippy::missing_safety_doc)]
// The tools/list schema is one json! literal, which needs more macro recursion
// than the default 128 once every tool is declared.
#![recursion_limit = "1024"]

/// `"1 block"` / `"8 blocks"`: a count always agrees with the noun it labels.
pub fn plural(count: u64, singular: &str, plural: &str) -> String {
    format!("{count} {}", if count == 1 { singular } else { plural })
}

pub mod analysis;
pub mod apk;
pub mod assembler;
pub mod axml;
pub mod batch;
pub mod call_graph;
pub mod cff;
pub mod clones;
pub mod code_export;
pub mod crash;
pub mod cross;
pub mod dataflow;
pub mod decompile_queue;
pub mod decompiler;
pub mod deobf;
pub mod dex;
pub mod dex_patch;
pub mod dex_query;
pub mod diff;
pub mod disasm;
pub mod discovery;
pub mod elf_parser;
pub mod emulator;
pub mod fingerprints;
pub mod ghidra;
pub mod ghidra_helper;
pub mod hermes;
pub mod hermes_worker;
pub mod il2cpp;
pub mod install;
pub mod jni_bridge;
pub mod jni_resolver;
pub mod link;
pub mod manifest;
pub mod mcp;
pub mod model;
pub mod output_schema;
pub mod package_report;
pub mod patcher;
pub mod pattern;
pub mod plugins;
pub mod propagation;
pub mod relocs;
pub mod request;
pub mod resources;
pub mod scanner;
pub mod signatures;
pub mod signing;
pub mod string_heatmap;
pub mod triage;
pub mod xref;
pub mod xref_index;

pub use discovery::{discover, DiscoveredFunction, DiscoveryReport, MAX_SCANNED_BYTES};
pub use elf_parser::ElfContext;
pub use il2cpp::{load_global_metadata, load_script_json};
pub use jni_resolver::resolve_jni_offset;
pub use model::{CodeIns, ElfInfo, SData};
pub use patcher::{apply_quick_patch, assemble_and_patch, PatchResult, QuickPatchType};
pub use plugins::{
    apply_plugin_patch, run_plugin, PluginFinding, PluginManifest, PluginPatch, PluginReport,
    PluginRule,
};
pub use propagation::{
    propagate_callers, propagate_exact, resolve_seed_patch, PatchPropagationReport,
    PropagateOptions, PropagatedPatch, PropagationMode,
};
pub use scanner::{
    calculate_entropy_report, scan_security, EntropyReport, ScanReport, SectionEntropy,
    SecurityFinding,
};
pub use signatures::{
    build as build_signatures, identify as identify_functions, IdentifyReport, SignatureFile,
};
pub use xref::{find_callers_to, get_hierarchy, CallHierarchy, CalleeItem, XRefItem, XRefResponse};
