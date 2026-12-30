//! What the decompiler shows must do what the bytecode does. Each test is a
//! mistake older versions made in bundles of the released compilers. v100 has
//! no released compiler; its fixture is from a build of static_h 64d47e223980.

use elftrace::hermes::HermesBundle;

const VERSIONS: [u32; 4] = [96, 98, 99, 100];

fn bundle(version: u32) -> HermesBundle {
    let path = format!(
        "{}/tests/fixtures/hermes/paths_v{version}.hbc",
        env!("CARGO_MANIFEST_DIR")
    );
    HermesBundle::open_path(&path, "paths.hbc").expect("open the fixture")
}

fn decompile(version: u32, name: &str) -> String {
    let bundle = bundle(version);
    let id = bundle
        .functions(0, usize::MAX, name)
        .items
        .into_iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("v{version}: no function {name}"))
        .id;
    bundle.decompile(id).expect("decompile")
}

#[test]
fn undefined_in_a_literal_does_not_shift_the_values_after_it() {
    for version in VERSIONS {
        let text = decompile(version, "literals");
        for part in ["a: 1", "b: undefined", "c: \"x\"", "d: null", "e: true"] {
            assert!(text.contains(part), "v{version}: no `{part}` in\n{text}");
        }
    }
}

#[test]
fn the_code_after_a_try_also_follows_the_catch() {
    for version in VERSIONS {
        let text = decompile(version, "sharedTail");
        let catch = text.find("catch").unwrap_or_else(|| panic!("{text}"));
        assert!(text[catch..].contains("\"end\""), "v{version}:\n{text}");
        assert!(text[catch..].contains(".join()"), "v{version}:\n{text}");
    }
}

#[test]
fn a_switch_case_does_not_run_into_the_code_of_another() {
    for version in VERSIONS {
        let text = decompile(version, "fallthrough");
        // "two" belongs to the cases 1 and 2. Written once after all of the
        // others, it overwrote "three" and "many".
        let last = text.rfind("two").unwrap_or_else(|| panic!("{text}"));
        let others = text.find("many").unwrap_or_else(|| panic!("{text}"));
        let own_branch = text[others.min(last)..others.max(last)].contains("else");
        assert!(last < others || own_branch, "v{version}:\n{text}");
    }
}

#[test]
fn a_value_read_before_a_store_is_not_read_after_it() {
    for version in VERSIONS {
        let text = decompile(version, "readBeforeStore");
        let store = text
            .find(".n = \"new\"")
            .unwrap_or_else(|| panic!("{text}"));
        assert!(text[..store].contains("= arg0.n"), "v{version}:\n{text}");
    }
}

#[test]
fn a_string_built_in_a_loop_keeps_what_it_has() {
    for version in VERSIONS {
        let text = decompile(version, "buildInLoop");
        assert!(text.contains("str + arg0["), "v{version}:\n{text}");
    }
}

#[test]
fn a_patched_bundle_of_each_compiler_opens_again_unchanged_elsewhere() {
    for version in VERSIONS {
        let mut patched = bundle(version);
        let target = patched
            .strings(0, usize::MAX, "zero")
            .items
            .into_iter()
            .find(|s| s.value == "zero")
            .expect("the string `zero`");
        patched
            .patch_string(target.id, "a much longer string")
            .expect("patch");
        let again = HermesBundle::open(patched.export().to_vec(), "patched.hbc").expect("reopen");
        let before = bundle(version);
        let functions = before.functions(0, usize::MAX, "").items;
        assert_eq!(
            functions.len(),
            again.functions(0, usize::MAX, "").items.len()
        );
        for f in &functions {
            let text = before.decompile(f.id).unwrap();
            assert_eq!(
                again.decompile(f.id).unwrap(),
                text.replace("\"zero\"", "\"a much longer string\""),
                "v{version}: {}",
                f.name
            );
        }
    }
}
