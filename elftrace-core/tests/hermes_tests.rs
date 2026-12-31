use elftrace::hermes::HermesBundle;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/hermes/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn bundle(name: &str) -> HermesBundle {
    HermesBundle::open(fixture(name), name).expect("open fixture")
}

fn fixture_path(name: &str) -> String {
    format!(
        "{}/tests/fixtures/hermes/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

#[test]
fn open_path_maps_the_bundle_and_still_patches() {
    let path = fixture_path("jsx_cycle_v96.hbc");
    let mut bundle = HermesBundle::open_path(&path, "jsx_cycle_v96.hbc").expect("open from path");
    let summary = bundle.summary();
    assert_eq!(summary.file, "jsx_cycle_v96.hbc");
    assert_eq!(summary.size_bytes, fixture("jsx_cycle_v96.hbc").len());
    assert!(!bundle.disasm(0).unwrap().rows.is_empty());

    // Parsing from a path drops the parser's full-buffer copy; a patch must
    // still get its raw bytes back and land the change in the export.
    let target = bundle
        .strings(0, usize::MAX, "")
        .items
        .into_iter()
        .find(|s| {
            !s.identifier && s.value.len() > 3 && s.value.chars().all(|c| c.is_ascii_graphic())
        })
        .expect("no patchable string in the fixture");
    let report = bundle
        .patch_string(target.id, "ELFTRACE_PATH_PATCH")
        .expect("patch string");
    assert_eq!(report.patches, 1);
    let reopened = HermesBundle::open(bundle.export().to_vec(), "patched.hbc").expect("re-parses");
    assert!(reopened
        .strings(0, usize::MAX, "")
        .items
        .iter()
        .any(|s| s.value == "ELFTRACE_PATH_PATCH"));
}

#[test]
fn open_path_rejects_missing_and_non_hermes_files() {
    assert!(HermesBundle::open_path("/no/such/file.hbc", "x").is_err());
    let elf = format!(
        "{}/tests/fixtures/arm32_sample.so",
        env!("CARGO_MANIFEST_DIR")
    );
    let error = match HermesBundle::open_path(&elf, "arm32_sample.so") {
        Err(error) => error,
        Ok(_) => panic!("an ELF must not open as a Hermes bundle"),
    };
    assert!(error.contains("not a Hermes bundle"), "{error}");
}

#[test]
fn open_reports_header_for_v96() {
    let bytes = fixture("jsx_cycle_v96.hbc");
    let bundle = HermesBundle::open(bytes.clone(), "jsx_cycle_v96.hbc").unwrap();
    let summary = bundle.summary();
    assert_eq!(summary.version, 96);
    assert_eq!(summary.file, "jsx_cycle_v96.hbc");
    assert_eq!(summary.size_bytes, bytes.len());
    assert_eq!(summary.opened_bytes, bytes.len());
    assert_eq!(summary.patches, 0);
    assert!(summary.function_count > 0, "no functions in the fixture");
    assert!(summary.string_count > 0, "no strings in the fixture");
    assert_eq!(summary.source_hash.len(), 40, "SHA-1 is 20 bytes of hex");
    assert!(bundle.export() == bytes.as_slice());
}

#[test]
fn older_versions_open_and_disassemble() {
    for (name, version) in [("jsx_cycle_v59.hbc", 59u32), ("jsx_cycle_v84.hbc", 84)] {
        let bundle = bundle(name);
        assert_eq!(bundle.summary().version, version, "{name}");
        let first = bundle.disasm(0).expect("disassemble function 0");
        assert!(!first.rows.is_empty(), "{name}: no instructions");
    }
}

#[test]
fn functions_page_and_filter() {
    let bundle = bundle("jsx_cycle_v96.hbc");
    let all = bundle.functions(0, 4, "");
    assert_eq!(all.total, bundle.summary().function_count as usize);
    assert_eq!(all.items.len(), all.total.min(4));
    assert_eq!(all.items[0].id, 0);
    for function in &all.items {
        assert!(
            !function.name.is_empty(),
            "function {} has no name",
            function.id
        );
        assert!(
            function.size > 0,
            "function {} has an empty body",
            function.id
        );
    }

    let page = bundle.functions(1, 2, "");
    assert_eq!(page.total, all.total);
    assert_eq!(page.items.len(), all.total.min(2));
    assert_eq!(page.items[0].id, 1);

    let want = all.items[1].name.clone();
    let filtered = bundle.functions(0, 100, &want.to_uppercase());
    assert!(filtered.items.iter().any(|function| function.name == want));
    assert!(filtered.total <= all.total);
}

#[test]
fn strings_page_and_filter() {
    let bundle = bundle("jsx_cycle_v96.hbc");
    let all = bundle.strings(0, 5, "");
    assert_eq!(all.total, bundle.summary().string_count as usize);
    assert_eq!(all.items.len(), 5);
    assert_eq!(all.items[0].id, 0);
    assert_eq!(all.items[1].id, 1);

    let needle = all.items[1].value.clone();
    if !needle.is_empty() {
        let hits = bundle.strings(0, 100, &needle);
        assert!(hits.items.iter().all(|s| s.value.contains(&needle)));
        assert!(hits.total >= 1);
    }
}

#[test]
fn disasm_rows_track_hasm() {
    let bundle = bundle("jsx_cycle_v96.hbc");
    let disasm = bundle.disasm(0).unwrap();
    assert_eq!(disasm.id, 0);
    assert!(!disasm.rows.is_empty(), "no instruction rows");
    assert!(disasm.hasm.lines().count() >= disasm.rows.len());

    let mut previous = None;
    for row in &disasm.rows {
        assert!(
            !row.mnemonic.is_empty(),
            "row at {} has no mnemonic",
            row.offset
        );
        assert!(row.size > 0, "row at {} has zero size", row.offset);
        if let Some(previous) = previous {
            assert!(row.offset > previous, "offsets not ascending");
        }
        previous = Some(row.offset);
        assert!(
            disasm.hasm.contains(&row.mnemonic),
            "row mnemonic {} missing from HASM text",
            row.mnemonic
        );
    }
    // Rows are numbered from the start of the body, and the body starts where
    // the function header says it does.
    let function = bundle.functions(0, 1, "").items.remove(0);
    assert_eq!(disasm.rows[0].offset, 0);
    assert_eq!(disasm.base_offset, function.offset);
    assert_eq!(disasm.name, function.name);

    assert!(bundle.disasm(9_999).is_err(), "unknown function must fail");
}

#[test]
fn decompile_returns_javascript() {
    let bundle = bundle("jsx_cycle_v96.hbc");
    let js = bundle.decompile(0).expect("decompile function 0");
    assert!(!js.trim().is_empty(), "empty decompilation");
    assert!(
        js.contains("function") || js.contains("=>") || js.contains('('),
        "not JavaScript:\n{js}"
    );
    assert!(
        !js.starts_with("// Error"),
        "decompiler reported an error:\n{js}"
    );
    assert!(bundle.decompile(9_999).is_err());
}

#[test]
fn patch_string_survives_reopen() {
    let mut bundle = bundle("jsx_cycle_v96.hbc");
    let original = bundle.export().to_vec();

    // A plain printable string, not an identifier: those are the ones a patch
    // can grow without disturbing the hash table.
    let target = bundle
        .strings(0, usize::MAX, "")
        .items
        .into_iter()
        .find(|s| {
            !s.identifier && s.value.len() > 3 && s.value.chars().all(|c| c.is_ascii_graphic())
        })
        .expect("no patchable string in the fixture");

    let replacement = "ELFTRACE_PATCHED_STRING_VALUE";
    let report = bundle
        .patch_string(target.id, replacement)
        .expect("patch string");
    assert_eq!(report.patches, 1);
    assert_eq!(report.opened_bytes, original.len());

    let exported = bundle.export().to_vec();
    assert_ne!(exported, original, "export is byte-identical to the source");

    let reopened = HermesBundle::open(exported, "patched.hbc").expect("patched bundle re-parses");
    let strings = reopened.strings(0, usize::MAX, "");
    assert!(
        strings.items.iter().any(|s| s.value == replacement),
        "patched value is missing from the reopened string table"
    );
    assert_eq!(reopened.summary().patches, 0);
}

#[test]
fn patch_function_roundtrips_identical_hasm() {
    let mut bundle = bundle("jsx_cycle_v96.hbc");
    let before = bundle.disasm(0).unwrap();

    let report = bundle
        .patch_function(0, &before.hasm)
        .expect("assemble HASM back");
    assert_eq!(report.patches, 1);

    let after = bundle.disasm(0).unwrap();
    assert_eq!(after.hasm, before.hasm, "HASM changed on a no-op patch");
    assert_eq!(after.rows, before.rows);

    let reopened = HermesBundle::open(bundle.export().to_vec(), "roundtrip.hbc")
        .expect("round-tripped bundle parses");
    assert_eq!(reopened.disasm(0).unwrap().hasm, before.hasm);
}

#[test]
fn patch_function_change_lands_in_export() {
    let mut bundle = bundle("jsx_cycle_v96.hbc");
    let before = bundle.disasm(0).unwrap();

    // Rewrite the operand of one instruction, keeping every other line: the
    // body keeps its shape and the change is observable in the export.
    let mut lines: Vec<String> = before.hasm.lines().map(str::to_string).collect();
    let index = lines
        .iter()
        .position(|line| line.split_whitespace().count() >= 3)
        .expect("no instruction with an operand in function 0");
    let mut parts = lines[index].splitn(3, char::is_whitespace);
    let offset = parts.next().unwrap().to_string();
    let mnemonic = parts.next().unwrap().to_string();
    let operands = parts.next().unwrap().to_string();
    let edited = format!("{offset}  {mnemonic} {operands}, 999");
    lines[index] = edited.clone();
    let hasm = lines.join("\n");

    match bundle.patch_function(0, &hasm) {
        Ok(report) => {
            assert_eq!(report.patches, 1);
            let after = bundle.disasm(0).unwrap();
            assert_ne!(after.hasm, before.hasm, "edited operand did not survive");
            assert!(after.hasm.contains(&edited.trim().to_string()));
            let reopened =
                HermesBundle::open(bundle.export().to_vec(), "edited.hbc").expect("parses");
            assert_eq!(reopened.disasm(0).unwrap().hasm, after.hasm);
        }
        Err(error) => {
            // An operand the instruction cannot encode must be rejected with a
            // message naming the assemble step, never exported as garbage.
            assert!(error.contains("assemble"), "unexpected error: {error}");
            let reopened =
                HermesBundle::open(bundle.export().to_vec(), "unchanged.hbc").expect("parses");
            assert_eq!(reopened.disasm(0).unwrap().hasm, before.hasm);
            assert_eq!(bundle.summary().patches, 0);
        }
    }
}

#[test]
fn json_shapes_match_the_bridge_contract() {
    let bundle = bundle("jsx_cycle_v96.hbc");

    let summary = serde_json::to_value(bundle.summary()).unwrap();
    for key in [
        "file",
        "version",
        "function_count",
        "string_count",
        "size_bytes",
        "opened_bytes",
        "patches",
        "source_hash",
    ] {
        assert!(summary.get(key).is_some(), "summary: {key} missing");
    }

    let functions = serde_json::to_value(bundle.functions(0, 2, "")).unwrap();
    assert!(functions["total"].is_number(), "page: total missing");
    let items = functions["items"].as_array().expect("page: items array");
    assert_eq!(items.len(), 2);
    for key in ["id", "name", "param_count", "registers", "offset", "size"] {
        assert!(items[0].get(key).is_some(), "function: {key} missing");
    }

    let disasm = serde_json::to_value(bundle.disasm(0).unwrap()).unwrap();
    for key in ["id", "name", "base_offset", "hasm", "rows"] {
        assert!(disasm.get(key).is_some(), "disasm: {key} missing");
    }
    let row = &disasm["rows"][0];
    for key in ["offset", "size", "mnemonic", "operands"] {
        assert!(row.get(key).is_some(), "row: {key} missing");
    }

    let strings = serde_json::to_value(bundle.strings(0, 1, "")).unwrap();
    let entry = &strings["items"][0];
    for key in ["id", "value", "utf16", "identifier"] {
        assert!(entry.get(key).is_some(), "string: {key} missing");
    }
}

#[test]
fn string_xrefs_point_at_the_functions_that_load_a_string() {
    let bundle = bundle("jsx_cycle_v96.hbc");
    let function_count = bundle.summary().function_count;

    // The fixture is small, so ask every string rather than guessing an id.
    let mut referenced = 0usize;
    let mut total = 0usize;
    let mut first: Option<(u32, elftrace::hermes::StringXref)> = None;
    for entry in bundle.strings(0, 5000, "").items {
        let xrefs = bundle.string_xrefs(entry.id).expect("scan");
        total += xrefs.len();
        if !xrefs.is_empty() {
            referenced += 1;
            first.get_or_insert((entry.id, xrefs[0].clone()));
        }
        for xref in &xrefs {
            assert!(xref.function_id < function_count, "{xref:?}");
            assert!(!xref.name.is_empty(), "{xref:?} has no function name");
            assert!(!xref.opcode.is_empty(), "{xref:?} has no opcode");
        }
    }
    assert!(total > 0, "no string in the fixture is referenced by code");
    assert!(referenced > 0);

    // The row is the instruction the disassembly shows at that offset.
    let (id, xref) = first.expect("a referenced string");
    let disasm = bundle.disasm(xref.function_id).expect("disassemble xref");
    let row = disasm
        .rows
        .iter()
        .find(|row| row.offset == xref.offset)
        .unwrap_or_else(|| panic!("string {id}: no instruction at {:#x}", xref.offset));
    assert_eq!(
        row.mnemonic, xref.opcode,
        "string {id} at {:#x}",
        xref.offset
    );

    // The row also carries the function's own entry point, which is what a jump
    // to the function needs; the instruction offset alone cannot address it.
    let function = bundle
        .functions(0, 5000, "")
        .items
        .into_iter()
        .find(|function| function.id == xref.function_id)
        .expect("the referencing function is in the table");
    assert_eq!(function.offset, xref.function_offset);
    assert_eq!(function.name, xref.name);

    // The Kotlin model reads these exact keys; `function_offset` is the one the
    // jump uses, `offset` is the instruction that loads the string.
    let wire = serde_json::to_value(&xref).expect("xref serializes");
    for key in ["function_id", "name", "offset", "function_offset", "opcode"] {
        assert!(wire.get(key).is_some(), "xref json: {key} missing");
    }

    // The scan is cached, so a second question answers identically, and an id
    // outside the table has no references instead of panicking.
    assert_eq!(
        bundle.string_xrefs(id).unwrap(),
        bundle.string_xrefs(id).unwrap()
    );
    assert!(bundle.string_xrefs(u32::MAX).unwrap().is_empty());
}

#[test]
fn rejects_non_hermes_bytes() {
    let elf = HermesBundle::open(b"\x7fELF not a hermes bundle at all".to_vec(), "libfoo.so");
    let error = match elf {
        Ok(_) => panic!("ELF bytes opened as a Hermes bundle"),
        Err(error) => error,
    };
    assert!(error.contains("not a Hermes bundle"), "{error}");

    let short = match HermesBundle::open(vec![0u8; 4], "short.hbc") {
        Ok(_) => panic!("a 4-byte file opened as a Hermes bundle"),
        Err(error) => error,
    };
    assert!(short.contains("not a Hermes bundle"), "{short}");
}

#[test]
fn function_calls_are_the_closure_edges_around_a_function() {
    let bundle = bundle("jsx_cycle_v96.hbc");
    let function_count = bundle.summary().function_count;
    let size = bundle.export().len() as u32;
    assert!(
        bundle.function_calls(function_count).is_err(),
        "an id past the function table is an error, not an empty answer"
    );

    // Every closure edge must read the same from both ends: the parent's
    // `closures` and the child's `callers`, at the same instruction.
    let mut edges = 0usize;
    for id in 0..function_count {
        let calls = bundle.function_calls(id).expect("function calls");
        assert_eq!(calls.id, id);
        assert!(!calls.name.is_empty(), "function {id} has no name");

        for caller in &calls.callers {
            edges += 1;
            assert!(caller.function_id < function_count, "{caller:?}");
            assert!(!caller.name.is_empty(), "{caller:?} has no name");
            assert!(!caller.opcode.is_empty(), "{caller:?} has no opcode");
            assert!(
                caller.function_offset < size,
                "{caller:?} is outside the bundle"
            );

            // The reported offset holds the instruction the disassembly shows,
            // so the row and the edge cannot drift apart.
            let disasm = bundle
                .disasm(caller.function_id)
                .expect("disassemble caller");
            let row = disasm
                .rows
                .iter()
                .find(|row| row.offset == caller.offset)
                .unwrap_or_else(|| panic!("{caller:?}: no instruction at that offset"));
            assert_eq!(row.mnemonic, caller.opcode, "{caller:?}");

            let parent = bundle.function_calls(caller.function_id).expect("parent");
            assert!(
                parent
                    .closures
                    .iter()
                    .any(|c| c.function_id == id && c.offset == caller.offset),
                "{caller:?} does not list #{id} among its closures"
            );
        }

        for closure in &calls.closures {
            assert!(closure.function_id < function_count, "{closure:?}");
            assert!(!closure.name.is_empty(), "{closure:?} has no name");
            assert!(!closure.opcode.is_empty(), "{closure:?} has no opcode");
            let child = bundle.function_calls(closure.function_id).expect("child");
            assert!(
                child.callers.iter().any(|c| c.function_id == id),
                "{closure:?} does not list #{id} among its callers"
            );
        }
    }
    assert!(edges > 0, "the fixture creates no closures");
}

#[test]
fn decompile_reflects_a_string_patch() {
    let mut bundle = bundle("jsx_cycle_v96.hbc");

    // Warm the cached parse before the bundle is rewritten.
    bundle.decompile(0).expect("decompile before patch");

    let mut chosen = None;
    for string in bundle.strings(0, usize::MAX, "").items {
        if string.identifier || string.value.len() < 4 {
            continue;
        }
        let Some(xref) = bundle
            .string_xrefs(string.id)
            .expect("scan")
            .into_iter()
            .next()
        else {
            continue;
        };
        let js = bundle.decompile(xref.function_id).expect("decompile");
        if js.contains(&string.value) {
            chosen = Some((string, xref.function_id, js));
            break;
        }
    }
    let (string, function_id, before) =
        chosen.expect("no referenced string literal in the fixture");

    let replacement = "ELFTRACE_CACHE_INVALIDATION";
    bundle
        .patch_string(string.id, replacement)
        .expect("patch string");

    let after = bundle
        .decompile(function_id)
        .expect("decompile after patch");
    assert_ne!(after, before, "decompile served the pre-patch bundle");
    assert!(
        after.contains(replacement),
        "patched literal missing from the decompilation:\n{after}"
    );

    let fresh = HermesBundle::open(bundle.export().to_vec(), "patched.hbc").expect("re-parses");
    assert_eq!(after, fresh.decompile(function_id).unwrap());
}

/// The preview and the patch agree, and the preview changes nothing.
#[test]
fn a_string_preview_shows_what_the_patch_then_does() {
    let mut bundle = bundle("jsx_cycle_v96.hbc");
    let before = bundle.export().to_vec();
    let entries = bundle.strings(0, 5000, "").items;
    let used = |identifier: bool| {
        let found = entries.iter().find(|s| {
            s.identifier == identifier
                && s.value.len() > 2
                && !bundle.string_xrefs(s.id).unwrap().is_empty()
        });
        found.expect("a string the code uses").clone()
    };
    let (name, text) = (used(true), used(false));

    let preview = bundle.preview_string(name.id, "renamed").unwrap();
    assert!(preview.identifier && preview.uses >= preview.functions && preview.functions > 0);
    assert!(
        preview.notes[0].starts_with("A property or variable name"),
        "{preview:?}"
    );

    let preview = bundle.preview_string(text.id, "caf\u{e9} \"x\"").unwrap();
    assert_eq!(
        (preview.from.as_str(), preview.identifier),
        (text.value.as_str(), false)
    );
    assert!(
        preview.notes.iter().any(|n| n.contains("UTF-16")),
        "{preview:?}"
    );
    let place = preview.places[0].clone();
    assert_ne!(place.before, place.after);
    assert_eq!(bundle.export(), before.as_slice());

    bundle.patch_string(text.id, "caf\u{e9} \"x\"").unwrap();
    let after = bundle.preview_string(text.id, "other").unwrap();
    assert_eq!(after.places[0].before, place.after);
    assert_eq!(after.uses, preview.uses);

    let taken = bundle.preview_string(text.id, &name.value).unwrap();
    assert!(
        taken
            .notes
            .iter()
            .any(|n| n.contains("has this text already")),
        "{taken:?}"
    );
    assert!(bundle.preview_string(u32::MAX, "x").is_err());
}

/// "caf\u{e9}" takes five bytes in UTF-8, as many as an ASCII string of five.
#[test]
fn a_text_that_needs_utf16_survives_at_the_same_byte_length() {
    let mut bundle = bundle("jsx_cycle_v96.hbc");
    let entry = bundle
        .strings(0, 5000, "")
        .items
        .into_iter()
        .find(|s| !s.utf16 && s.value.len() > 4);
    let entry = entry.unwrap();
    let text = format!("{}\u{e9}", "x".repeat(entry.value.len() - 2));
    bundle.patch_string(entry.id, &text).unwrap();
    let again = HermesBundle::open(bundle.export().to_vec(), "again.hbc").unwrap();
    assert_eq!(again.strings(entry.id as usize, 1, "").items[0].value, text);
}

#[test]
fn strings_in_object_literals_have_references() {
    let bundle = bundle("jsx_cycle_v98.hbc");
    let strings = bundle.strings(0, 5000, "").items;
    let entry = strings.iter().find(|s| s.value == "createElement");
    let xrefs = bundle.string_xrefs(entry.unwrap().id).unwrap();
    assert!(
        xrefs
            .iter()
            .any(|xref| xref.opcode == "NewObjectWithBuffer"),
        "{xrefs:?}"
    );
}

#[test]
fn a_stack_trace_place_finds_its_function() {
    let bundle = bundle("jsx_cycle_v96.hbc");
    let all = bundle.functions(0, 5000, "").items;
    assert_eq!(all[0].virtual_offset, 0);
    for pair in all.windows(2) {
        assert_eq!(
            pair[1].virtual_offset,
            pair[0].virtual_offset + pair[0].size
        );
    }
    let wanted = all.iter().skip(1).find(|f| f.size > 2).unwrap();
    let column = wanted.virtual_offset + 1;
    for filter in [
        format!(":{column}"),
        format!("1:{column}"),
        format!("at f (address at index.android.bundle:1:{column})"),
    ] {
        let page = bundle.functions(0, 10, &filter);
        assert_eq!((page.total, page.items[0].id), (1, wanted.id), "{filter}");
    }
    assert_eq!(bundle.functions(0, 10, "1:99999999").total, 0);
    assert_eq!(
        bundle
            .functions(0, 5000, &wanted.id.to_string())
            .items
            .iter()
            .filter(|f| f.id == wanted.id)
            .count(),
        1
    );
}

/// The listing of function `name`, and its id.
fn listing(bundle: &HermesBundle, name: &str) -> (u32, String) {
    let id = bundle.functions(0, 1, name).items.remove(0).id;
    (id, bundle.disasm(id).unwrap().hasm)
}

/// `hasm` with a `Mov r0, r0` at the very top, above any label there.
fn one_line_longer(hasm: &str) -> String {
    format!("Mov r0, r0\n{hasm}")
}

/// The instruction under each label that another line names, in the order the
/// lines name them. It stays the same when a jump, a switch case or a `try`
/// moves along with the instruction it leads to.
fn destinations(hasm: &str) -> Vec<String> {
    let lines: Vec<&str> = hasm.lines().collect();
    let under = |label: &str| {
        let at = lines.iter().position(|line| *line == format!("{label}:"));
        let at = at.unwrap_or_else(|| panic!("no {label} in {hasm}"));
        let next = lines[at + 1..].iter().find(|line| !line.ends_with(':'));
        // Without the offset in front, and without the labels it names itself.
        let text = next.expect("an instruction").split_once("  ").unwrap().1;
        text.split([' ', ',']).next().unwrap().to_string()
    };
    hasm.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| {
            word.starts_with('L') && word.len() > 1 && word[1..].bytes().all(|c| c.is_ascii_digit())
        })
        .map(under)
        .collect()
}

#[test]
fn patching_one_of_two_identical_functions_leaves_the_other() {
    for name in ["patch_v96.hbc", "patch_v99.hbc"] {
        let mut bundle = bundle(name);
        let (member, before) = listing(&bundle, "isMember");
        let (admin, other) = listing(&bundle, "isAdmin");
        let offset = |b: &HermesBundle, id| b.disasm(id).unwrap().base_offset;
        assert_eq!(offset(&bundle, member), offset(&bundle, admin), "{name}");

        let edited = before.replace("100", "1");
        assert_ne!(edited, before);
        bundle.patch_function(member, &edited).unwrap();

        let reopened = HermesBundle::open(bundle.export().to_vec(), name).unwrap();
        assert_eq!(listing(&reopened, "isMember").1, edited, "{name}");
        assert_eq!(listing(&reopened, "isAdmin").1, other, "{name}");
        assert_ne!(
            offset(&reopened, member),
            offset(&reopened, admin),
            "{name}"
        );
    }
}

#[test]
fn an_added_line_moves_jumps_switch_cases_and_try_blocks() {
    for name in ["patch_v96.hbc", "patch_v99.hbc"] {
        for function in ["guard", "color"] {
            let mut bundle = bundle(name);
            let (id, before) = listing(&bundle, function);
            let rows = bundle.disasm(id).unwrap().rows.len();
            bundle
                .patch_function(id, &one_line_longer(&before))
                .unwrap();

            let reopened = HermesBundle::open(bundle.export().to_vec(), name).unwrap();
            let (_, after) = listing(&reopened, function);
            assert_eq!(reopened.disasm(id).unwrap().rows.len(), rows + 1);
            assert!(!destinations(&before).is_empty(), "{name} {function}");
            assert_eq!(
                destinations(&after),
                destinations(&before),
                "{name} {function}\n{after}"
            );
            let code = reopened.decompile(id).unwrap();
            assert_eq!(code.contains("catch"), function == "guard", "{code}");
        }
    }
}

#[test]
fn a_number_that_does_not_fit_is_refused() {
    let mut bundle = bundle("patch_v96.hbc");
    let (id, before) = listing(&bundle, "isMember");
    let error = bundle
        .patch_function(id, &before.replace("100", "300"))
        .unwrap_err();
    assert!(error.contains("takes 0 to 255, not 300"), "{error}");
    assert_eq!(bundle.summary().patches, 0);
}
