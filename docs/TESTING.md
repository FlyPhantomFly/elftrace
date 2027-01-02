# Building and testing ELFTrace

## Build

```sh
tools/build_engine.sh                                  # arm64 engine + Ghidra helper into app/src/main/jniLibs
./gradlew testDebugUnitTest assembleRelease            # Kotlin tests + app/build/outputs/apk/release/app-release.apk
python3 tools/check_native_alignment.py app/build/outputs/apk/release/app-release.apk
```

Toolchain: Rust stable (CI pins 1.95.0), cargo-ndk 3.5.4, an NDK
(`ANDROID_NDK_HOME`; CI uses r30, the development machine r29), JDK 21,
AGP 9.5.2 / Gradle 9.6.0. `libnative_rt.so` (Ghidra) is prebuilt; to rebuild
it see `tools/ghidra-decompiler/`.

## Host tests

```sh
tools/host_test.sh                       # everything
tools/host_test.sh --test mcp_tests      # one test binary
cd elftrace-core && cargo fmt --check
```

- CI installs `gcc-aarch64-linux-gnu`. Without it, `host_test.sh` puts
  NDK-clang shims on `PATH`.
- Tests run with one thread: the home folder, the plugins and signatures
  folders, and the decompiler backend are process-global.
- Every fixture is committed, and a missing one fails its test
  (`tests/common/mod.rs`). A test skips itself only for a tool or a build this
  machine lacks (`clang`, a C compiler, the arm64 engine): it prints `SKIP` and
  counts as passed. `ELFTRACE_NO_SKIP=1`, which CI sets, makes that a failure.
- Two tests need the Ghidra library built for the host and are `#[ignore]`d.
- `clippy` on Rust newer than CI's 1.95.0 reports newer lints in old code.
  Only fix lints in code you change.

| Test file | Covers |
|---|---|
| `tests/v3_regression_tests.rs` | one test per 3.0.0 fix |
| `tests/v31_extension_tests.rs` | close_file, paging, decompile `timeout_ms`, cancellation, SSE, server_status, user plugins, script functions, signatures |
| `tests/helper_process_tests.rs` | the Ghidra helper against a stand-in library (`tests/fixtures_src/fake_decomp`): crash, cancel, hang and deadline recovery, progress forwarding, stderr tail |
| `tests/ghidra_cache_tests.rs` | Ghidra listing cache hits and invalidation (rename, patch, undo, helper restart), helper health and `server_status`, driven through the helper binary and the stand-in library |
| `tests/mcp_tests.rs` | the MCP protocol, every tool dispatches, annotations (it pins the tool count and the write-tool list), and the tool count and links in the documents |
| `tests/home_folder_tests.rs` | MCP path confinement (including symlinks through folders that do not exist yet and `~` paths), side inputs and outputs, and that write tools never overwrite the input |
| `tests/conditions_tests.rs` | in-house decompiler output for small compiled functions on x86-64, i686 and ARMv7 (conditions, register calls, function ends) |
| `tests/roundtrip_tests.rs` | the C the in-house decompiler writes, in its linear and its structured form, compiled with the host `clang` and run against the original source (AArch64, x86-64, i386, ARM, Thumb); each build names the functions that may contain a stated gap; skipped without `clang` |
| `tests/dex_tests.rs` | the `dex_*` tools on `sample.apk` / `sample.dex`, against `dexdump` output, damaged code, and the opened-package questions the app asks |
| `tests/hostile_input_tests.rs` | a fixed set of mutations over ELF, ZIP, AXML, `resources.arsc`, DEX and Hermes files: errors, never panics; replays every fuzzer crasher in `tests/fixtures/crashers/` |
| `tests/deadline_tests.rs` | a deeply nested function is decompiled quickly and compactly, and a cancel or a deadline stops the in-house engine and every wait |
| `tests/symtab_discovery_tests.rs` | function discovery, virtual tables, unwind entries, `RegisterNatives` tables and string references |
| `tests/diff_tests.rs` | build diffing: identical builds, changed/added/removed functions and paging (fixtures `diff_v1.so` / `diff_v2.so`), and bundles: an edited one and two bytecode versions |
| `tests/transport_session_tests.rs` | HTTP request edge cases (chunked bodies and every rejection status), per-client sessions (`Mcp-Session-Id` issuance, isolated patches/renames/`close_file`, scoped cancels, 404 and `DELETE`, app activity across sessions, eviction), sessions kept across a server restart and by cache eviction, ARM32 quick-patch mode, `input_bytes_text`, canceled discovery |
| `tests/stateless_mcp_tests.rs` | MCP revision 2026-07-28: discovery, required `_meta` and headers with every refusal, workspaces beside sessions, cancel by hanging up, both revisions on one stdio stream |
| `tests/code_export_tests.rs` | `export_code`: every function once, JSON form, callees through the PLT, paging, deadline and cancel, session edits included, the app's session API, and bundles with a source map that is decoded and checked |
| `tests/output_schema_tests.rs` | every tool's reply against its `outputSchema` (strict: an undeclared key fails), `structuredContent`, and the keys descriptions name |
| `tests/apk_tests.rs`, `tests/batch_tests.rs` | the ZIP and split-bundle reader, extraction limits, ABI choice, and folder triage |
| `tests/axml_tests.rs`, `tests/resources_tests.rs` | binary XML, manifest facts and `resources.arsc` lookups, including hostile counts |
| `tests/link_tests.rs`, `tests/cross_tests.rs` | DEX `native` methods joined to library exports and `RegisterNatives`, and strings shared across layers |
| `tests/emulator_tests.rs`, `tests/buffer_triage_tests.rs` | real Unicorn runs of the committed fixtures: loader, import stubs, reports, buffers in and out |
| `tests/emulator_system_tests.rs` | the simulated system on every architecture (`build-system.sh`): syscalls, mappings, threads, time, Java fields, hostile arguments, instruction trace and memory diff |
| `tests/accuracy_tests.rs`, `tests/audit_tests.rs`, `tests/decompiler_readability_tests.rs` | lifter and code generation accuracy, malformed ELF input, and the readability of the emitted C |
| `tests/assembler_tests.rs` | the assembler against the NDK's (`tests/fixtures/assembler.txt`) and against the fixtures' listings, vector and system lines that must read back as typed, padding, and the patches offered for a branch or call |
| `tests/structuring_tests.rs`, `tests/jumptable_tests.rs`, `tests/ladder_tests.rs` | loops, conditions and early exits, and `br xN` jump tables |
| `tests/switch_tests.rs` | switches as Clang (`-O0`, `-O2`) and older GCC compile them for every architecture (`build-switches.sh`): every case found, tables in the code, the flowchart and paths, and what is refused |
| `src/decompiler/structuring/place.rs` | a proof that the structured form takes the same steps as the control-flow graph, on random graphs and on every function of the fixtures |
| `tests/propagation_tests.rs`, `tests/signature_tests.rs` | patch propagation to equivalent code, and function signatures: what a body hash ignores, merging releases, files of older versions, names from callers, and the shipped libraries |
| `tests/hermes_tests.rs`, `tests/mapped_image_tests.rs`, `tests/plugin_manifest_check.rs` | the Hermes session, the copy-on-write ELF mapping, and that every bundled plugin runs without a script error |
| `tests/hermes_paths_tests.rs` | small programs of the released v96, v98 and v99 compilers and of a v100 development build: `undefined` in literals, the code after a `try`, `switch` cases, reads before a store, and that a patched bundle opens again with nothing else changed |
| `tests/hermes_tables_tests.rs` | a generated bundle of every bytecode version, and the opcode and builtin numbers of v98, v99 and v100; `tools/check_hermes_version.py` (needs the network, nightly in CI) compares the tables with the released compilers |
| `tests/hermes_worker_tests.rs` | the process hermes-decomp runs in: same answers as in-process, one worker per open bundle, killed by a cancel or a deadline, a crash costs one function, and the helper running it from the engine library |
| `src/hermes.rs` (`fallback_tests`) | the HASM fallback when hermes-decomp panics (a test-only hook forces the panic), inside and outside an MCP request, that a cancel stays an error, and that a canceled whole-bundle scan is not cached |
| `src/il2cpp.rs` | the method names of a `script.json`, plain and gzipped, and its size limit |
| `src/request.rs` | the cancellation tokens the app passes to JNI and how `with_token` runs a call under them |
| `tests/plugin_limit_tests.rs` | how much a plugin may scan, that its mistakes are reported, and that a cancel stops it |
| `tests/analysis_tests.rs` | the whole-library analyses against `fixtures_src/analysis.c` (`build-analysis.sh`): listing pages, call graph, clones, string heatmap, radar, Thumb string references, stub overrides and signature export |
| `tests/deobf_tests.rs` | the deobfuscation scan against `fixtures_src/deobf.c` (`build-deobf.sh`) on AArch64, Thumb and x86-64: planted patterns, stack strings, the key a string is decoded with, a decryptor run in the emulator, and patching only what is safe to skip |
| `tests/cff_tests.rs` | control flow flattening against `fixtures_src/flatten.c` (`build-flatten.sh`) on AArch64, ARM, Thumb, x86-64 and i386 at `-O0` and `-O2`: recovered branches against the source, patched functions run by the emulator beside the originals, wrong patches refused, programs' own interpreters and loops left alone, and the three MCP tools. `fixtures_src/folded.s` adds by hand what optimizers do to a dispatcher (a step folded into it, a pointer moved on by a load, a next state chosen at the start), and one fixture has no section headers |
| `tests/package_edit_tests.rs` | `dex_patch`, `dex_patches` and `dex_undo` per session and workspace, and what `apk_rebuild` writes with them, with manifest switches and into a split bundle |
| `tests/feature_tools_tests.rs` | what `apk_rebuild`, `patch_callers`, the decryptor, Il2Cpp names and `validate_plugin` do, beyond the shape of their replies |

`./gradlew testDebugUnitTest` runs the Robolectric and Compose tests under
`app/src/test/`; `core/IncomingFileTest.kt` pins the Open with / Share intent
filters, `FileProvider` paths and input classification, and
`ui/BuildDiffSheetTest.kt` renders the build-diff sheet;
`viewmodel/RecentFilesTest.kt` checks what is kept of a file, and for how long,
against a real database; `ui/PackageScreenTest.kt`
renders every place of the package screen (both themes, 200% text, landscape)
to `app/build/reports/screenshots/` and `viewmodel/PackageBrowserTest.kt`
drives its state against a recording engine, as `ui/CodeExportSheetTest.kt`
and `viewmodel/CodeExporterTest.kt` do for the code export and
`ui/IdentifySheetTest.kt` and `viewmodel/FunctionIdentifierTest.kt` for the
library functions,
`ui/HermesStringEditViewTest.kt` and `viewmodel/HermesStringEditorTest.kt` for
the string editor; `ui/NewScreensTest.kt` renders the start screen, the Tools
tab, exports, jobs and messages, `ui/PaletteContrastTest.kt` checks that text is
readable in every theme, accent and page tint, and `viewmodel/TrailTest.kt` walks
back and forward; `core/AppLogoTest.kt` checks that the launcher has one entry and
that every logo fits a round icon and keeps its face in one color. The Compose tests
also cover the cancel/elapsed UI in the decompile, emulate and Hermes screens.

`tests/fixtures/sample.apk` is built by `tests/fixtures_src/build-apk.sh`
(aapt2 and an `android.jar` from the SDK); rebuild it only when the
manifest or resources there change. `tests/fixtures_src/build-natives.sh`
(NDK) builds the `natives_table*`, `cpp_classes*`, `conditions_*`,
`roundtrip_*` and `emu_loader*` libraries from the sources beside it.

`core/McpServerSettingsTest.kt` pins who can reach the server under each
setting; `core/DexSurgeryTest.kt` checks the DEX writer's round trip, widened
constants, new strings, bodies, calls, added members and splitting. `app/schemas/` holds the database layout of each version; commit the
new file when the version goes up, so a migration can be tested from it.

`app/src/main/assets/licenses.txt` is written by
`tools/third_party_licenses.py --android`. CI compares it with the resolved
dependencies, so write it again after an update (the top of the script says
how).

`cargo audit` (`cargo install cargo-audit`) checks the engine's dependencies for
known vulnerabilities; `fuzz.yml` runs it every night.

`./gradlew lintDebug` runs Android lint; every finding fails it, here and in
CI. `app/build.gradle.kts` lists the checks that are off and why.

`./gradlew ktlintCheck` checks the Kotlin style and `./gradlew ktlintFormat`
fixes most of it; `.editorconfig` lists the rules that are off and why. Shell
scripts go through ShellCheck (`shellcheck $(git ls-files '*.sh')`, exceptions in
`.shellcheckrc`). CI runs both.

## Desktop server

```sh
tools/build_desktop.sh                       # elftrace-core/target/desktop/*.tar.gz
python3 tools/desktop_smoke.py elftrace-core/target/desktop/elftrace-mcp-*.tar.gz
```

The test unpacks the archive into an empty folder and starts it through a
symlink with an environment that names nothing of ELFTrace: Ghidra, plugins,
signatures, the Hermes worker, HTTP and the license list. The `desktop` job of
CI does both on Linux x86-64 and arm64 (`build.yml`) and on macOS arm64
(`macos.yml`, apart because a Mac runner is often not available).

## Fuzzing

`elftrace-core/fuzz/` holds one `cargo-fuzz` target per parser: `elf`, `apk`,
`manifest`, `resources`, `dex` and `hermes`. The code each one drives is in
`fuzz/parsers.rs`, shared with `tests/hostile_input_tests.rs`. It needs nightly
Rust and `cargo install cargo-fuzz`:

```sh
cd elftrace-core
fuzz/seed.sh                                      # corpus from the fixtures
cargo +nightly fuzz run dex -- -max_total_time=300
```

`.github/workflows/fuzz.yml` runs every target for 15 minutes each night and
keeps the corpus between runs. A crash fails the job and is attached to it as
an artifact. To fix one: copy the minimized input to
`tests/fixtures/crashers/<target>/`, see `hostile_input_tests` fail, fix the
parser, and commit both.

## Device

Device tests run on a rooted arm64 Android phone over USB. Set
`ANDROID_SERIAL` to its serial; the MCP server listens on 8765, reached
through `adb forward`.

```sh
ANDROID_SERIAL=<serial> tools/ci_device_smoke.sh app/build/outputs/apk/release/app-release.apk --cancel
```

The script installs the APK and starts the service from a root shell, which
also reads the server's token from the app's settings. It
copies the app's own libraries and three fixtures into `<home>/ci-smoke`, the
scratch folder the tests read from, and a plugin into `<home>/plugins`. Then
`tools/device_smoke.py` checks the server (17 checks with `--cancel`) and
`tools/device_ui.py` drives the app: an APK opened from another app, the
package screen with its tabs, the Security tab of its library, the Plugins
tab and the Settings dialog. `UI_DISPLAY=none` skips the screens, and
`UI_DISPLAY=<id>` runs them on a second display (`scrcpy --new-display`) while
the phone's own stays untouched. The script removes its files and the port
forward on exit, including after a failure, and fails fast if the
server never answers. The CI job `device-test` runs the same script, with
`--cancel`, on an emulator. A tag is published by the `release` job only
after it passes, and only when the APK was signed by `tools/sign_release.sh`
and carries the release key's certificate (secrets
`ELFT_RELEASE_KEYSTORE_B64`, `ELFT_RELEASE_KEYSTORE_PASS`,
`ELFT_DEBUG_KEYSTORE_B64`); CI keeps versionCode from
`app/build.gradle.kts`. The release job names the asset
`ELFTrace_<version>.apk` and uses the matching `CHANGELOG.md` section as the
release body.

### Updating from the last release

A clean install cannot show that an update loses the user's work, as one once
deleted the plugins. `tools/update_test.py` installs the last release, starts
it once, writes a pinned file with a name of its own, a renamed function, a
bookmark and a patch into its workspace database, and a plugin into its plugin
folder, installs the new APK over it and checks that all of them are still
there once the database has migrated to the newest schema in `app/schemas/`:

```sh
ANDROID_SERIAL=emulator-5554 tools/update_test.py ../releases/ELFTrace_4.0.0.apk app/build/outputs/apk/release/app-release.apk
```

It needs root, so an emulator with a `google_apis` image (which also runs the
app's arm64 code), and it refuses a device where ELFTrace is installed:
`--allow-replace` uninstalls it first, which deletes its data. When the two
APKs have different signers, both are re-signed with a throwaway key so that
Android accepts the update. The `device-test` job runs it after the smoke test,
from the newest GitHub release, and keeps `update_test.json`.

Release signing: Gradle signs every build with the debug key, then
`tools/sign_release.sh <apk>` re-signs a release with key rotation (the
ELFTrace key for v3 on Android 9+, the old key for v2, and the lineage in
`tools/signing/`). This starts with 3.2.1; the 3.2.0 release APK is signed
with the old key only. Locally the release keystore and its password file
live in `~/.config/elftrace-signing/`, outside the repository; keep a backup
of that folder, because without the key no later release can update an
installed ELFTrace.

Record what you change on the phone and put it back: rotation settings, port
forwards, files in `/storage/emulated/0/ELFTrace`. The smoke script writes
`device_smoke.json`, `device_ui.json` and `logcat.txt` in the current directory; keep them out
of the repository. Never save screenshots or logcat that show account names,
or the MCP token.

## Results so far

Each row records the results for the released tag; `tools/host_test.sh` and
`tools/check_unit_test_results.py` report the current suite counts.

| Released version | Rust | Kotlin | Device |
|---|---|---|---|
| 5.0.1 | 886/886 | 631/631 | phone smoke 17/17, screens 7/7 on a side-by-side copy of the signed release APK; targeted in-house fallback decompile of `traverse_linked_list` from `accuracy_aarch64_O0.so` returned 2.5000 and 0.2500 (the fixed double cast); update from 5.0.0 on an Android 17 emulator keeps a pin, its name, a rename, a bookmark, a patch and a plugin (10/10, release-signed) |
| 5.0.0 | 885/885 | 631/631 | phone smoke 17/17, screens 7/7 on a side-by-side copy; targeted 11/11 on the phone and an API 37 emulator: constant widening and a new string, body replacement, start and returns calls, added method, field and class, split of a 65,500-method DEX into classes2.dex, with rebuilt APKs checked by dexdump and header checks; DexSurgery with core library desugaring on an API 26 emulator; update from 4.7.0 on an Android 17 emulator keeps a pin, its name, a rename, a bookmark, a patch and a plugin (10/10, release-signed); the final 5.0.0 APK on an Android 17 / API 37 emulator: smoke 17/17, screens 7/7, the local-network permission deny/allow flow and loopback / all-interfaces bind, and large DEX, Hermes and Ghidra jobs under a manual 512 MB memory limit (the phone is API 36); follow-up on the same 5.0.0 copy: items 119, 117, 115 and 120 over MCP, JNI_OnLoad C from the Ghidra helper and the in-house fallback compiles with NDK clang, the four Help links, item 118 Patch String reload / Hex Jump / instruction Undo, the long message and small dialogs at 2x text (1200x900 and 1200x700 displays) and the finished-job notification |
| 4.7.0 | 864/864 | 602/602 | phone smoke 17/17, screens 7/7, both on a side-by-side copy; targeted 11/11: updating from 4.6.0 moves the daily check from 24 to 6 hours without the app being opened, `bcf_fold` folds and takes back on AArch64 (with and without atomics) and Thumb test libraries and names 38 branches in 11 functions on a protected library; update from 4.6.0 on an Android 16 emulator keeps a pin, its name, a rename, a bookmark, a patch and a plugin (10/10, release-signed) |
| 4.6.0 | 856/856 | 596/596 | phone smoke 17/17, screens 7/7, both on a side-by-side copy; targeted: `cff_scan`, `cff_recover` and `cff_deflatten` on 20 flattened sample functions, with the same replies as the desktop build; update from 4.5.0 on an Android 16 emulator keeps a pin, its name, a rename, a bookmark, a patch and a plugin (10/10, release-signed) |
| 4.5.0 | 835/835 | 589/589 | phone smoke 17/17, screens 7/7, both on a side-by-side copy; targeted: `undefined` in literals, the code after a `try` and reads before a store in v96, v98 and v99 bundles, and 51 functions of a large bundle (median 0.05 s); an unsigned `apk_rebuild` copy signed by Rebuild App and installed, an edit kept after a force-stop, a logo chosen in 4.4.0 kept; update from 4.4.0 on an Android 16 emulator keeps a pin, its name, a rename, a bookmark, a patch and a plugin (10/10, release-signed) |
| 4.4.0 | 820/820 | 575/575 | phone smoke 16/16, screens 7/7, both on a side-by-side copy on a second display; by script: two views that follow each other, going on at the same function and tab after the process ended, a long export that goes on outside the app, Undo from the message bar, choosing each new logo with the app staying open; update from 4.3.0 on an Android 16 emulator keeps a pin, its name, a rename, a bookmark, a patch and a plugin (10/10, release-signed) |
| 4.3.0 | 809/809 | 542/542 | phone smoke 16/16, screens 7/7 on a second display; targeted 22/22 with the same replies as the desktop server, path confinement 5/5, read-only mode 12/12; Frida 17 hooks 6/6 (ARM64 and Thumb); update from 4.2.0 on an Android 16 emulator keeps a pin, its name, a rename, a bookmark, a patch and a plugin (10/10, release-signed) |
| 4.2.0 | 766/766 | 487/487 | phone smoke 16/16, screens 7/7; targeted 11/11 (manifest switches: debuggable `run-as`, cleartext HTTP 200, exported component launched from outside on a non-debuggable app, user-CA TLS trust, in-place network security config edit, stale build discarded); update from 4.1.0 on an Android 14 emulator keeps a pin, its name, a rename, a bookmark, a patch and a plugin (10/10, release-signed) |
| 4.1.0 | 738/738 | 470/470 | phone smoke 16/16, screens 7/7 on a second display; targeted 7/7 (callers questions cost a round trip once indexed, `search_code` by import and instruction, `read_crash` by build ID and another build's); update from 4.0.0 on an Android 14 emulator keeps a pin, its name, a rename, a bookmark, a patch and a plugin (10/10, release-signed) |
| 4.0.0 | 715/715 | 395/395 | phone smoke 16/16, screens 7/7 (Settings dialog with General, Updates and About); on a second display while the phone was in use. Version 3.7.0 skipped: another clone's release numbering conflicts with the next increment after 3.6.4 |
| 3.6.4 | 715/715 | 368/368 | phone smoke 16/16, screens 6/6, an update from 3.6.3 that keeps a plugin of one's own; on emulators (Android 11 and 16) a backup and restore with a 30 MB pinned file |
| 3.6.3 | 709/709 | 363/363 | phone smoke 16/16, screens 6/6; by script, with the practice library of the advanced walkthrough: a registered Java method run with right and wrong input, addresses inside nameless functions, the Referenced filter, and references that name their function |
| 3.6.2 | 709/709 | 363/363 | phone smoke 16/16, screens 6/6; by script, with a real Unity library and its `script.json`: 174,583 names kept over a restart, a name given by hand wins, clearing them, and a damaged copy |
| 3.6.1 | 708/708 | 360/360 | phone smoke 16/16, screens 6/6; by script: callers, run, decompiled code, star and rename from the middle of a function, names in Compare Builds, the kept list filter |
| 3.6.0 | 707/707 | 359/359 | phone smoke 16/16, screens 6/6; by script: bundle edits kept and undone, whole-file hex search, names in decompiled code, notes, Security tab, installed apps, a Java string in an emulation, and an app rebuilt, signed, uninstalled and installed through Android's own questions |
| 3.5.0 | 698/698 | 295/295 | phone smoke 16/16, screens 4/4; targeted 18/18 (61 tools, token refused with 401, bundled signature libraries, export, build diff, emulator system calls on five targets, resources and prompts); 25 cold starts without a crash; keyboard, multi-select, Recent Files and Licenses by hand |
| 3.4.0 | 579/579 | 169/169 | phone smoke 7/7; targeted 15/15 (58 tools, `dex_*` tools, signature check, 1,404 emulator runs of the round-trip fixtures on five architectures against the host, 264 functions decompiled) |
| 3.3.0 | 469/469 | 152/152 | phone smoke 7/7; targeted 15/15 (build provenance and schema, chunked body, 400/501/415/413/431 statuses, connection and SSE caps with 503, `~` paths, ARM32 ARM/Thumb patch modes, cache keeps edited sessions, `input_bytes_text`, discover/identify/Hermes scan cancel, unsaved patch survives a port restart) |
| 3.2.1 | 458/458 | 149/149 | phone smoke 7/7; targeted 11/11 (annotations/schema, strings offset, path confinement, overwrite refusals, classes.dex extract, assembler guard, Hermes rollback, CORS preflight/413); failed-bind service check 1/1 |
| 3.2.0 | 446/446 | 149/149 | smoke 7/7; 5 targeted checks (outputSchema/structuredContent, server_status 3.2.0, hbc_info path, HASM fallback before the v99 pin); with the v99 pin: smoke 7/7 and 9/9 targeted checks, functions 370 and 901 decompile; CI `device-test` smoke 7/7 on the emulator (with cancel check); Code tab not driven |
| 3.1.0 | 433/433 | 149/149 | smoke 7/7; helper restart after cancel; SSE progress and cancel on hang-up; home plugin |
| 3.0.0 | 419/419 | 149/149 | 132-call battery identical across 3 processes, 131/132 equal to 2.0.0-fixed; token/LAN matrix; parallel server |
