//! `outputSchema` for every MCP tool whose reply is a JSON object.
//!
//! The schemas are written in a compact notation so the whole table reads like
//! the replies themselves:
//!
//! * `str`, `int`, `num`, `bool`, `any`: JSON scalars (`any` is unconstrained).
//! * `[T]`: an array of `T`.
//! * `{key: T, other?: T}`: an object; `key?` marks a key that may be absent.
//! * `{*: T}`: a map from any key to `T` (counts per resource type).
//! * A trailing `?` on a type (`str?`, `{..}?`) also allows `null`.
//!
//! The published schemas leave objects open (no `additionalProperties:
//! false`), so a client written against them keeps working when a key is
//! added. `tests/output_schema_tests.rs` is stricter: it fails on any key a
//! schema does not declare, which keeps this table and the replies in step.
//! `elftrace-mcp --schemas` prints them closed ([`close`]) for code generators.

use serde_json::{json, Map, Value};

/// Shared pieces, spliced in with `$NAME` before parsing.
const PIECES: &[(&str, &str)] = &[
    (
        "$REF",
        "{from: str, to: str, kind: str, instruction: str, caller_function: str?}",
    ),
    (
        "$HBCREF",
        "{function_id: int, name: str, offset: int, function_offset: int, opcode: str}",
    ),
    ("$DIRS", "[{dir: str, source: str}]"),
    (
        "$SECURITY",
        "{category: str, name: str, address: int, offset: int, matched_value: str, \
          severity: str, description: str}",
    ),
    (
        "$CFFNODE",
        "{address: str, kind: str, next: [str], condition?: str, at?: str, why?: str}",
    ),
    (
        "$DECODED",
        "{address: str, original: str, text: str, label: str, source: str}",
    ),
    (
        "$DEXEDIT",
        "{dex: str, class: str, method: str, signature: str, kind: str, at: int?, value: str?, \
          smali: str?, position: str?, target: str?}",
    ),
    ("$STACKSTRINGS", "[{address: str, text: str}]"),
    (
        "$PAGE",
        "{line_offset: int, returned_lines: int, total_lines: int, next_line_offset: int?, note?: str}",
    ),
    (
        "$FOUND",
        "{abi: str, library: str, via: str, symbol: str, address: int}",
    ),
];

/// Tool name and reply shape. `decompile` is missing on purpose: it answers
/// with plain pseudo-C text, not JSON.
const SHAPES: &[(&str, &str)] = &[
    ("current_file", "{name: str?, path: str?, kind: str?, open: bool}"),
    (
        "list_imports",
        "{open: {name: str, path: str, size: int}?, dir: str?, \
          files: [{name: str, path: str, size: int, modified_unix: int}], hint: str?}",
    ),
    (
        "elf_info",
        "{path: str, arch: str, e_machine: int, entry: str, is_64: bool, soname: str, \
          interpreter: str?, libraries: [str], \
          relocations: {formats: [str], count: int, problem: str?}, \
          symbol_count: int, segment_count: int, \
          segments: [{type: str, flags: str, vaddr: str, offset: str, filesz: int, memsz: int}], \
          sections: [{name: str, type: str, flags: str, vaddr: str, offset: str, size: int}]}",
    ),
    (
        "list_symbols",
        "{total_matched: int, offset: int, returned: int, \
          symbols: [{name: str, demangled: str?, address: str, size: int, thumb: bool, \
          defined: bool, jni_class: str?, jni_method: str?}]}",
    ),
    (
        "disassemble",
        "{address: str, count: int, \
          instructions: [{address: str, bytes: str, mnemonic: str, op_str: str, comment: str?}]}",
    ),
    ("xrefs", "{target_address: str, count: int, refs: [$REF]}"),
    (
        "search_code",
        "{hits: [{function: str, name: str, address: str, line: str}], more: int, next: int, \
          total: int, done: bool}",
    ),
    (
        "call_hierarchy",
        "{function_address: str, function_name: str, callers: [$REF], \
          callees: [{address: str, name: str, call_count: int, instruction: str}]}",
    ),
    (
        "trace_value",
        "{function_address: str, function_name: str, target: str, registers: [str], origin: str, \
          steps: [{address: str, instruction: str, role: str, note: str}]}",
    ),
    (
        "security_scan",
        "{total_findings: int, radar_score: int, findings: [$SECURITY]}",
    ),
    (
        "security_radar",
        "{path: str, radar_score: int, total_findings: int, \
          categories: [{category: str, weight: int, count: int, findings: [$SECURITY]}]}",
    ),
    (
        "deobf_scan",
        "{decoded: [$DECODED], emulated: [$DECODED], decryptors: [{address: str, name: str}], \
          decryptor_inputs: [str], stack_strings: $STACKSTRINGS, \
          patterns: [{kind: str, title: str, detail: str, address: str, patchable: bool, \
          safe: bool}], \
          summary: {decoded: int, emulated: int, decryptors: int, stack_strings: int, \
          patterns: int}, truncated: bool}",
    ),
    (
        "decode_string",
        "{results: [{label: str, text: str}], status: str}",
    ),
    (
        "deobf_stack_strings",
        "{count: int, stack_strings: $STACKSTRINGS, truncated: bool}",
    ),
    (
        "deobf_emulate_decryptor",
        "{function: str, mode: str, returned: bool, stop_reason: str, return_value: str, \
          return_string: str?, output: str, output_text: str, input_len: int}",
    ),
    (
        "deobf_patch",
        "{path: str, patched: [str], skipped: [str], undo_entries: int}",
    ),
    (
        "cff_scan",
        "{path: str, scanned: int, not_scanned: int, not_confirmed: int, flattened_count: int, \
          candidates: int, \
          offset: int, returned: int, \
          functions: [{name: str, address: str, size: int, score: num, cases: int, \
          dispatcher: str, state: str, flattened: bool}]}",
    ),
    (
        "cff_recover",
        "{path: str, function: str, address: str, size: int, score: num, dispatcher: str, \
          predispatcher: str, state: str, patchable: bool, doubts: [str], entry: $CFFNODE, \
          cases: [$CFFNODE], unreached: [str]}",
    ),
    (
        "cff_deflatten",
        "{path: str, function: str, address: str, applied: bool, \
          patches: [{address: str, case: str, targets: [str], original: str, patched: str, \
          before: [str], after: [str]}], left: [{case: str, at: str?, why: str}], \
          paths_compared: int, runs_compared: int, undo_entries: int}",
    ),
    (
        "bcf_fold",
        "{path: str, scanned?: int, not_scanned?: int, foldable_count?: int, offset?: int, \
          returned?: int, functions?: [{name: str, address: str, size: int, branches: int}], \
          function?: str, address?: str, applied?: bool, \
          branches?: [{address: str, instruction: str, taken: bool, target: str, \
          original: str, patched: str, reads: [{address: str, name: str?, value: str}]}], \
          left?: [{address: str, instruction: str, why: str}], runs_compared?: int, \
          undo_entries?: int}",
    ),
    (
        "find_clones",
        "{path: str, count: int, \
          clones: [{fingerprint: str, size: int, members: [str], names: [str]}]}",
    ),
    (
        "string_heatmap",
        "{path: str, cells: int, truncated: bool, \
          rows: [{function: str, function_name: str, strings: int, sample: [str]}]}",
    ),
    (
        "call_graph",
        "{path: str, nodes: int, edges: int, truncated: bool, \
          rows: [{from: str, to: str, from_name: str, to_name: str, count: int}]}",
    ),
    (
        "patch_ideas",
        "{address: str, ideas: [{kind: str, instruction: str}]}",
    ),
    (
        "patch_callers",
        "{path: str, target: str, dry_run: bool, callers: [str], patched: [str], \
          skipped: [str], undo_entries: int}",
    ),
    (
        "apk_rebuild",
        "{output: str, entries: [str], dex_edits: int, manifest: [str], manifest_notes: [str], \
          bytes: int, removed: [str], signed: bool, note: str}",
    ),
    (
        "load_il2cpp_script",
        "{path: str, script: str, methods: int, symbols: int}",
    ),
    (
        "validate_plugin",
        "{valid: bool, errors: [str], id?: str, name?: str, version?: str, rules?: int, \
          has_script?: bool, \
          test?: {plugin_id: str, findings: int, error: str?, truncated: bool}}",
    ),
    (
        "add_plugin",
        "{path: str, id: str, name: str, rules: int, has_script: bool, replaced: bool}",
    ),
    (
        "entropy",
        "{overall_entropy: num, overall_verdict: str, is_likely_packed: bool, \
          sections: [{name: str, address: int, size: int, entropy: num, is_executable: bool, \
          is_high_entropy: bool, status: str}]}",
    ),
    (
        "strings",
        "{total_matched: int, offset: int, returned: int, \
          strings: [{address: str, offset: str, size: int, string: str}]}",
    ),
    (
        "discover_functions",
        "{added: int, known: int, scanned_bytes: int, truncated: bool, function_count: int, \
          fde_count: int, string_ref_count: int, \
          functions: [{name: str, address: str, size: int, thumb: bool}], \
          plt_imports: [{stub: str, name: str}], vtables: [{address: str, class: str}]}",
    ),
    (
        "list_plugins",
        "{count: int, dir: str?, dirs: $DIRS, plugins: [{file: str, source: str, id?: str, \
          name?: str, version?: str, description?: str, rule_count?: int, has_script?: bool, \
          overridden?: bool, error?: str}]}",
    ),
    (
        "run_plugin",
        "{plugin_id: str, plugin_name: str, total_findings: int, truncated: bool, error: str?, \
          findings: [{rule_name: str, rule_type: str, address: int, offset: int, \
          matched_value: str, severity: str, description: str, symbol_name: str?, \
          patch: {mode: str, value: str, offset: int}?}]}",
    ),
    (
        "read_bytes",
        "{address: str, file_offset: str, length: int, hex: str, ascii: str}",
    ),
    ("binary_facts", "{rpath: str?, init_constructors: int}"),
    ("resolve_jni", "{offset: str, index: int, method: str?}"),
    (
        "resolve_import",
        "{address: str, kind: str, symbol: str?, plt_stub?: str?, target?: str, hint?: str}",
    ),
    (
        "function_info",
        "{address: str, name: str, start: str, end: str, size: int, thumb: bool, source: str, \
          eh_frame: {start: str, size: int}?}",
    ),
    (
        "find_pattern",
        "{pattern: str, section: str, scanned_bytes: int, count: int, truncated: bool, \
          matches: [{address: str, section_offset: str}]}",
    ),
    (
        "list_patches",
        "{count: int, undo_depth: int, hint: str?, \
          patches: [{patch: int, address: str, length: int, original: str, patched: str}]}",
    ),
    (
        "list_signatures",
        "{count: int, dirs: $DIRS, libraries: [{name: str, arch: str, functions: int, \
          built_from: str?, source: str}]}",
    ),
    (
        "export_code",
        "{output: str, bytes: int, functions: int, decompiled: int, in_house: int, failed: int, \
          errors: [{name: str, address: str, error: str}], stopped: str?, next_offset: int?, \
          source_map?: str}",
    ),
    ("open_workspace", "{workspace: str}"),
    (
        "close_workspace",
        "{workspace: str, closed: bool, had_unsaved_edits: bool}",
    ),
    (
        "server_status",
        "{version: str, read_only: bool, \
          build: {rustc: str?, target: str?, profile: str?, ndk: str?, cargo_ndk: str?, \
          hermes_decomp: str?}, \
          decompiler: {mode: str, helper?: str, restarts?: int, stderr_tail?: str, note?: str}, \
          decompiler_queue: int, \
          running: [{id: str, tool: str, seconds: int, done: int, total: int, \
          queue_position: int?}], \
          open_files: [{path: str, kind: str, busy_with: str?, busy_seconds: int?}]}",
    ),
    (
        "close_file",
        "{path: str, was_open: bool, closed: [{kind: str, discarded_patches: int}]}",
    ),
    ("rename_function", "{address: str, name: str}"),
    (
        "rename_variable",
        "{function: str, variable: str, name: str, type: str?, variables: [{variable: str, name: str, type: str?}]}",
    ),
    (
        "assemble",
        "{address: str, bytes: str, length: int, text: [str], replaces: [str], padding: int, \
          predictable: bool}",
    ),
    (
        "patch",
        "{address: str, kind: str, original: str, patched: str, undo_entries: int, warning: str?}",
    ),
    ("undo", "{restored: [str], remaining: int}"),
    ("save", "{output: str, bytes: int}"),
    (
        "emulate_function",
        "{path: str, function: str, symbol: str?, returned: bool, stop_reason: str, \
          return_value: int, return_value_hex: str, return_string: str?, return_jstring: str?, \
          arg_registers: [str], stack_pointer: str, \
          imports_called: [{name: str, calls: int}], syscalls: [{name: str, calls: int}], \
          stub_log: [{name: str, args: [str], return_value: str?, handled: str, \
          return_string: str?}], \
          instructions?: {executed: int, steps: [{address: str, text: str, changed: str}]}, \
          memory_changes?: {changes: [{region: str, address: str, size: int, before: str, \
          after: str}], dropped: int}, \
          writes: [{address: str, size: int}], write_bytes: int, \
          trace: [{address: str, symbol: str?, kind: str, count: int}], trace_dropped: int, \
          strings: [str], buffer_address: str?, output_address: str?, output: str?, \
          output_text: str?, output_len: int?, fault: {access: str, address: str}?, \
          skipped_relocations: int, stub_imports: int, constructed: str?, setup_note: str?, \
          jni: {table: str, live_vm: bool, served: [{name: str, calls: int}], refused: str?}?, \
          warnings: [str], summary: str, \
          output_file?: str, output_bytes?: int, output_sha256?: str}",
    ),
    (
        "path_to_offset",
        "{target_address: int, function_address: int, function_name: str, block_address: int, \
          function_offset: int, \
          decision_points: [{address: int, instruction: str, edge: str, target_address: int}]}",
    ),
    (
        "read_crash",
        "{library: {name: str, build_id?: str}, process?: str, signal?: str, abort?: str, \
          frames: int, matched: int, different_build: bool, \
          stacks: [{frames: [{index: int, pc: str, library: str, symbol?: str, build_id?: str, \
          match?: str, function?: str, function_address?: str, offset?: int}]}]}",
    ),
    (
        "apk_list",
        "{path: str, libraries: int, dex_files: int, abis: [str], splits: [str], anomalies: [str], \
          total: int, offset: int, returned: int, truncated: bool, \
          entries: [{name: str, size: int, compressed_size: int, method: str, kind: str}]}",
    ),
    (
        "apk_extract",
        "{output: str, entry: str, kind: str, bytes: int}",
    ),
    (
        "apk_info",
        "{path: str, package: str?, version_name: str?, version_code: int?, min_sdk: int?, \
          target_sdk: int?, abis: [str], dex_files: [str], hermes_files: [str], \
          dex: [{name: str, size: int, version: str, classes: int, methods: int, strings: int, \
            checksum_ok: bool, signature_ok: bool}], \
          libraries: [{name: str, abi: str, size: int}], \
          signing: {schemes: [str], signer_sha256: str?, \
            lineage: [{sha256: str, capabilities: [str]}], verified: bool, verdict: str, \
            verification_error: str?, error: str?}, \
          fingerprints: [{name: str, kind: str, evidence: str}], splits: [str], anomalies: [str], \
          manifest: {package: str?, version_name: str?, version_code: int?, min_sdk: int?, \
            target_sdk: int?, compile_sdk: int?, label: str?, icon: str?, label_ref: int?, \
            icon_ref: int?, debuggable: bool?, allow_backup: bool?, extract_native_libs: bool?, \
            uses_cleartext_traffic: bool?, permissions: [str], features: [str], \
            activities: [str], services: [str], receivers: [str], providers: [str], \
            launcher: str?, shared_libraries: [str], surface: [str], component_count: int}?, \
          manifest_error: str?, \
          resources: {total: int, named: int, types: {*: int}}?, resources_error: str?}",
    ),
    (
        "apk_native_links",
        "{dex_files: int, declared: int, resolved: int, unresolved: int, truncated: bool, \
          abis: [str], \
          methods: [{class: str, name: str, signature: str, found: [$FOUND], \
            registered: [$FOUND], missing_in: [str], candidates: [str]}], \
          undeclared_exports: [{abi: str, library: str, symbol: str, address: int}], \
          errors: [str]}",
    ),
    (
        "apk_resources",
        "{path: str, total: int, named: int, types: {*: int}, returned: int, \
          truncated: bool, \
          resources: [{id: str, package: str?, type: str?, name: str?, \
            value: {kind: str, value: any}?}], error: str?}",
    ),
    (
        "apk_components",
        "{path: str, package: str?, total: int, returned: int, truncated: bool, surface: [str], \
          components: [{kind: str, name: str, exported: bool?, effective_exported: bool, \
            permission: str?, read_permission: str?, write_permission: str?, process: str?, \
            authorities: [str], \
            intent_filters: [{actions: [str], categories: [str], data: [str], priority: int?}], \
            deep_links: [str], launcher: bool, concerns: [str]}]}",
    ),
    (
        "apk_icon",
        "{path: str, mime: str, size: int, density: str?, width: int?, height: int?, \
          adaptive: bool, declared: str?, candidates: [str], data_base64: str?}",
    ),
    (
        "apk_batch",
        "{directory: str, scanned: int, returned: int, truncated: bool, skipped: [str], \
          rows: [{file: str, size: int, package_name: str?, label: str?, version_name: str?, \
            version_code: int?, min_sdk: int?, target_sdk: int?, abis: [str], dex_files: int, \
            classes: int, native_libraries: int, signing: str, schemes: [str], fingerprints: [str], surface: [str], \
            concerns: int, error: str?}]}",
    ),
    (
        "dex_classes",
        "{path: str, dex_files: int, total: int, offset: int, returned: int, truncated: bool, \
          classes: [{dex: str, class: str, access: str, superclass: str?, interfaces: [str], \
            source_file: str?, fields: int, methods: int, \
            field_list?: [{name: str, type: str, access: str}], \
            method_list?: [{name: str, signature: str, access: str, code_bytes: int}]}]}",
    ),
    (
        "dex_strings",
        "{path: str, total: int, offset: int, returned: int, truncated: bool, \
          strings: [{dex: str, index: int, value: str}]}",
    ),
    (
        "dex_disasm",
        "{path: str, dex: str, class: str, name: str, signature: str, access: str, \
          registers: int, parameters: int, total: int, offset: int, returned: int, \
          truncated: bool, instructions: [{offset: int, mnemonic: str, operands: str}], \
          handlers: [str], error: str?, edits: int}",
    ),
    (
        "dex_xrefs",
        "{path: str, kind: str, target: str, offset: int, returned: int, truncated: bool, \
          references: [{dex: str, class: str, method: str, signature: str, offset: int, \
            mnemonic: str, target: str}]}",
    ),
    (
        "dex_patch",
        "{path: str, dex: str, class: str, method: str, signature: str, kind: str, at: int?, \
          value: str?, smali: str?, position: str?, target: str?, offset: int, before: [str], \
          after: [str], dry_run: bool, replaced: int, edits: int}",
    ),
    (
        "dex_patches",
        "{path: str, count: int, undo_depth: int, patches: [$DEXEDIT]}",
    ),
    (
        "dex_undo",
        "{path: str, undone: [$DEXEDIT], edits: int, undo_depth: int}",
    ),
    (
        "triage_constant",
        "{path: str, function: str, symbol: str?, attempted: int, returned: int, \
          constant_return: bool, same_writes: bool, same_strings: bool, is_constant: bool, \
          return_value: str?, notes: [str]}",
    ),
    (
        "build_signatures",
        "{source: str, output: str, arch: str, functions: int}",
    ),
    (
        "identify_functions",
        "{libraries: [str], considered: int, matched: int, renamed: int, returned: int, \
          matches: [{address: str, from: str, to: str, by: str, library: str}]}",
    ),
    (
        "diff_builds",
        "{old: {path: str, arch: str, function_count: int, named: int}, \
          new: {path: str, arch: str, function_count: int, named: int}, \
          matched: int, unchanged: int, changed: int, added: int, removed: int, \
          offset: int, returned: int, total_functions: int, truncated: bool, \
          string_table?: {added: int, removed: int, added_values: [str], removed_values: [str]}, \
          functions: [{status: str, name: str, match_reason: str, \
            similarity: num, block_similarity: num, string_similarity: num, \
            call_similarity: num, \
            old?: {id?: int, address: str, name: str, size: int, thumb: bool, blocks: int, \
              strings: int, calls: int}, \
            new?: {id?: int, address: str, name: str, size: int, thumb: bool, blocks: int, \
              strings: int, calls: int}, \
            strings_added: [str], strings_removed: [str], calls_added: [str], \
            calls_removed: [str], blocks_added: int, blocks_removed: int, \
            detail_truncated: bool, \
            detail: [{kind: str, old?: {address: str, text: str}, \
              new?: {address: str, text: str}}]}]}",
    ),
    (
        "hbc_info",
        "{path: str, kind: str, name: str, version: int, function_count: int, string_count: int, \
          size_bytes: int, opened_bytes: int, patches: int, source_hash: str}",
    ),
    (
        "hbc_functions",
        "{total: int, offset: int, returned: int, functions: [{id: int, name: str, \
          param_count: int, registers: int, offset: int, virtual_offset: int, size: int}]}",
    ),
    (
        "hbc_strings",
        "{total: int, offset: int, returned: int, \
          strings: [{id: int, value: str, utf16: bool, identifier: bool}]}",
    ),
    (
        "hbc_disasm",
        "{id: int, name: str, base_offset: int, \
          rows: [{offset: int, size: int, mnemonic: str, operands: str}], hasm?: str, \
          page?: {line_offset: int, total_rows: int, returned_rows: int, \
            total_hasm_lines?: int, returned_hasm_lines?: int, next_line_offset: int?, note?: str}}",
    ),
    (
        "hbc_decompile",
        "{id: int, name: str, code: str, decompiled: bool, note?: str, page?: $PAGE}",
    ),
    (
        "hbc_string_xrefs",
        "{id: int, value: str, total: int, xrefs: [$HBCREF]}",
    ),
    (
        "hbc_function_calls",
        "{id: int, name: str, callers: [$HBCREF], closures: [$HBCREF]}",
    ),
    (
        "hbc_patch_function",
        "{id: int, name: str, patches: int, size_bytes: int, opened_bytes: int}",
    ),
    (
        "hbc_patch_string",
        "{id: int, from: str, to: str, patches?: int, size_bytes?: int, opened_bytes?: int, \
          identifier?: bool, uses?: int, functions?: int, \
          places?: [{function_id: int, name: str, offset: int, before: str, after: str}], \
          notes?: [str]}",
    ),
    ("hbc_save", "{output: str, bytes: int, patches: int}"),
];

/// The published `outputSchema` of a tool, or `None` for a tool that answers
/// with plain text.
pub fn for_tool(name: &str) -> Option<Value> {
    let (_, shape) = SHAPES.iter().find(|(tool, _)| *tool == name)?;
    Some(parse(shape).unwrap_or_else(|e| panic!("outputSchema of {name}: {e}")))
}

/// Every tool with a schema, for the tests.
pub fn tools() -> impl Iterator<Item = &'static str> {
    SHAPES.iter().map(|(tool, _)| *tool)
}

/// Forbids keys the schema does not declare, in every object of it.
pub fn close(schema: &mut Value) {
    match schema {
        Value::Object(map) => {
            map.values_mut().for_each(close);
            if map.get("properties").is_some_and(Value::is_object) {
                map.entry("additionalProperties")
                    .or_insert(Value::Bool(false));
            }
        }
        Value::Array(items) => items.iter_mut().for_each(close),
        _ => {}
    }
}

/// Parse one shape into a JSON Schema.
pub fn parse(shape: &str) -> Result<Value, String> {
    let mut text = shape.to_string();
    // Pieces may use other pieces, so substitute until nothing changes.
    for _ in 0..4 {
        for (name, piece) in PIECES {
            text = text.replace(name, piece);
        }
    }
    let mut parser = Parser {
        chars: text.chars().collect(),
        pos: 0,
    };
    let value = parser.ty()?;
    parser.skip_ws();
    if parser.pos != parser.chars.len() {
        return Err(format!("trailing text at {}", parser.pos));
    }
    Ok(value)
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
}

impl Parser {
    fn skip_ws(&mut self) {
        while self.pos < self.chars.len() && self.chars[self.pos].is_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<char> {
        self.skip_ws();
        self.chars.get(self.pos).copied()
    }

    fn expect(&mut self, c: char) -> Result<(), String> {
        if self.peek() == Some(c) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected '{c}' at {}", self.pos))
        }
    }

    fn word(&mut self) -> String {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.chars.len()
            && (self.chars[self.pos].is_ascii_alphanumeric() || self.chars[self.pos] == '_')
        {
            self.pos += 1;
        }
        self.chars[start..self.pos].iter().collect()
    }

    fn ty(&mut self) -> Result<Value, String> {
        let mut value = match self.peek() {
            Some('[') => {
                self.pos += 1;
                let items = self.ty()?;
                self.expect(']')?;
                json!({"type": "array", "items": items})
            }
            Some('{') => self.object()?,
            _ => match self.word().as_str() {
                "str" => json!({"type": "string"}),
                "int" => json!({"type": "integer"}),
                "num" => json!({"type": "number"}),
                "bool" => json!({"type": "boolean"}),
                "any" => json!({}),
                other => return Err(format!("unknown type '{other}' at {}", self.pos)),
            },
        };
        if self.peek() == Some('?') {
            self.pos += 1;
            if let Some(kind) = value.get("type").cloned() {
                value["type"] = json!([kind, "null"]);
            }
        }
        Ok(value)
    }

    fn object(&mut self) -> Result<Value, String> {
        self.expect('{')?;
        if self.peek() == Some('*') {
            self.pos += 1;
            self.expect(':')?;
            let values = self.ty()?;
            self.expect('}')?;
            return Ok(json!({"type": "object", "additionalProperties": values}));
        }
        let mut properties = Map::new();
        let mut required = Vec::new();
        loop {
            let key = self.word();
            if key.is_empty() {
                return Err(format!("expected a key at {}", self.pos));
            }
            let optional = self.peek() == Some('?');
            if optional {
                self.pos += 1;
            }
            self.expect(':')?;
            let value = self.ty()?;
            if properties.insert(key.clone(), value).is_some() {
                return Err(format!("key '{key}' appears twice"));
            }
            if !optional {
                required.push(Value::String(key));
            }
            match self.peek() {
                Some(',') => self.pos += 1,
                Some('}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
        Ok(json!({"type": "object", "properties": properties, "required": required}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_shape_parses() {
        for tool in tools() {
            let schema = for_tool(tool).unwrap();
            assert_eq!(schema["type"], "object", "{tool} must reply with an object");
        }
    }

    #[test]
    fn notation_maps_to_json_schema() {
        let schema = parse("{a: int, b?: str?, c: [{d: bool}], e: {*: int}}").unwrap();
        assert_eq!(schema["required"], json!(["a", "c", "e"]));
        assert_eq!(schema["properties"]["b"]["type"], json!(["string", "null"]));
        assert_eq!(
            schema["properties"]["c"]["items"]["properties"]["d"]["type"],
            "boolean"
        );
        assert_eq!(
            schema["properties"]["e"]["additionalProperties"]["type"],
            "integer"
        );
        assert!(parse("{a: int").is_err());
        assert!(parse("{a: wat}").is_err());
    }
}
