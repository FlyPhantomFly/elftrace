# Roadmap

Development ideas for ELFTrace, open items first, ranked from highest to
lowest priority (correctness and safety first, then value for effort), then
the completed items. The numbers are stable IDs used by code comments and
`CHANGELOG.md` ("idea 24"); they are not ranks. Each item names the code it
touches.

hermes-decomp stays pinned to `FlyPhantomFly/hermes-decomp` until upstream
merges SymbioticSec/hermes-decomp#36; then pin upstream's merge commit.

## Known limits

- **In-process Hermes.** An embedder without the helper or `elftrace-mcp` runs
  hermes-decomp on a thread, which a cancel abandons but cannot stop.
- **Very large Hermes functions.** `export_code` writes a function over 512 KB
  as HASM: hermes-decomp needs many minutes for one.
- **Signatures.** They fit the compiler and options of the reference: the same
  OpenSSL release built by someone else matches in part or not at all. Only
  arm64 has whole-body signatures; the other architectures compare the first
  24 bytes, and no library for them ships.
- **In-process Ghidra.** Without the helper file (desktop builds,
  `ELFTRACE_DECOMP_INPROCESS=1`), a decompile notices a cancel or its
  timeout only after it returns, and a crash in it still takes the process
  down.
- **Session cache.** Per client session, up to 8 parsed files stay cached;
  files with unsaved edits (or a running request) are kept beyond that, but
  past 16 entries the oldest is dropped even if edited. Up to 32 client
  sessions stay warm (128 hard cap, dropping the oldest even if edited); idle
  sessions are evicted when a new one initializes.
- **Cancelling a plugin.** A cancel stops a byte search, `get_xrefs` and
  `callers` at once, but `find_strings`, `find_jni_methods` and `entropy_of`
  finish the pass over the file they are in.
- **Host tests.** CI installs `gcc-aarch64-linux-gnu`. Without it (as on the
  development machine), `tools/host_test.sh` provides NDK-clang shims.
- **Rebuild App.** It is offered while the app knows the package a file came
  from: open the library from its package, not from Recent Files.
- **Update notifications.** Android decides when the background check runs:
  at most once per interval, when the phone is online, and later in battery
  saving. A notification can come a day or more after a release.
- **Variable types.** A type the user gives a variable is written into its
  declaration only. Neither decompiler takes it as input (the Ghidra library is
  a committed build without an entry point for it), so the casts in the body
  stay as they were.
- **Bytecode edits.** Only three kinds, all the size of the code they replace:
  an object method can return only `null`, a new constant must fit its
  instruction, and a new string must already be in the DEX. The app keeps the
  edits until another package is opened.
- **Code search.** A text search decompiles every function, which takes minutes
  on a large library even with the in-house decompiler; it lists at most 20
  places a function and 2000 in all. Hermes bundles are not searched.
- **Data references.** Only calls and jumps are indexed: who uses a string
  or a global is still found by a pass over the code, each time.
- **Deobfuscation scan.** It goes by patterns, so what it reports are leads. It
  reads at most 1.5 million instructions and says when there was more.
- **Clone functions.** At most 40000 functions are compared.
- **APK rebuild over MCP.** `apk_rebuild` takes one APK, not a split bundle, and
  leaves it unsigned; the app's Rebuild App signs what was changed in the app.
- **Languages.** Hindi and Russian cover short labels (`ui/theme/Translations.kt`);
  explanations and messages are in English, and no native speaker has checked
  the wording.
- **HTTP transport.** Every response closes the connection (no keep-alive),
  and compressed request bodies are refused (`415`) rather than decoded.

## Open, highest priority first

### High





### Medium




### Low

The Android app comes first; the desktop server is kept working, not extended.

49. **macOS builds that do not depend on luck.** GitHub often has no free
    `macos-15` runner and cancels the job before it starts, so `macos.yml` is
    apart from `build.yml` and a release can go out without the macOS archive.
    The macOS server was last built and tested for 3.6.3. Find a runner that
    is there when needed (another image, a self-hosted Mac), make the archive
    part of the release again, and list it in `SHA256SUMS`. Touch `.github/workflows/macos.yml`,
    `.github/workflows/build.yml`.

## Not planned

Considered and left out, so they are not proposed again without a new reason:

- **A Java decompiler.** jadx does this well; the `dex_*` tools answer the
  questions that connect Java to native code.
- **Taint analysis and vulnerability rule packs.** Component `concerns`,
  security scans and plugins cover the native side; a general scanner is a
  different product.
- **An IL2CPP metadata parser.** The layout changes with every Unity version;
  ELFTrace reads the `script.json` that Il2CppDumper writes.
- **App bundles for the store (`.aab`).** They hold protobuf manifests and
  resources and are never installed on a device.

## Done

### Unreleased

72. **IDA view.** The whole image as one listing, read in pages: every function
    decoded from its own start, with strings and pointer slots between
    (`ElfContext::full_listing` in `src/elf_parser.rs`, `ui/screens/IdaView.kt`).

73. **Deobfuscation toolkit.** One scan for the app and MCP: encoded and
    stack-built strings, anti-debugging, decryptors run under the emulator, and
    NOPs for what is safe to skip (`src/deobf.rs`, `ui/screens/DeobfToolkit.kt`).

74. **Views of the whole library.** Security radar, call graph, string heatmap
    and clone groups behind one cancellable call (`src/analysis.rs`,
    `viewmodel/Insights.kt`, `ui/screens/Extras.kt`), with analysis reports and
    signature files (`viewmodel/AnalysisReport.kt`, `SignatureFiles.kt`).

75. **Appearance.** Theme, accent, page tint, text size, code font, and labels
    in Hindi and Russian (`ui/theme/Appearance.kt`,
    `ui/components/AppearanceDialog.kt`, `ui/theme/Localization.kt`,
    `ui/theme/Translations.kt`).

76. **A stricter MCP server.** The token encrypted with an Android Keystore key,
    a read-only mode enforced by the engine, and a client configuration to copy
    (`core/McpServer.kt`, `ui/components/McpServerDialog.kt`).

### 4.2.0

67. **Edit the manifest before a rebuild.** Rebuild App has Keep/On/Off
    switches for debuggable and cleartext traffic, Keep/Export all/Unexport
    all for components in base and split manifests, and trusting user
    certificates. The difference and caveats come from the same planner that
    builds, before Rebuild is enabled. `src/axml/edit.rs` writes binary XML
    with sorted framework attributes and resource-map slots;
    `src/manifest/edit.rs` edits base flags and network security config XML,
    adding a new `xml` resource through `src/resources.rs` (never overwriting
    an existing resource) when an app has no config. `core/ApkBuilder.kt` and
    `core/ApkRewriter.kt` add new members and put all parts back; the switches
    live in `viewmodel/ApkRebuilder.kt` and `ui/screens/RebuildSheet.kt`, opened
    from the package screen and package bar menus too. Verified with Rust
    tests (766 passed, 0 failed; host-Ghidra case run separately and passed),
    Kotlin tests (487 passed), `aapt2` cross-checks on rewritten manifests and
    extended tables, and on a phone: smoke 16/16, screens 7/7, and 11/11
    targeted checks where rebuilt apps installed and showed `run-as` working
    for debuggable, HTTP 200 for cleartext, external launch of an exported
    component on a non-debuggable app, and a TLS handshake with a user-installed
    CA succeeding; an update from 4.1.0 on an Android 14 emulator kept all 10
    checks.

### 4.1.0

69. **Test an update of the app before each release.** `tools/update_test.py`
    installs the last release, writes a pinned file with its own name, a rename,
    a bookmark, a patch and a plugin the way the app stores them, updates and
    checks every one after the database migrates; `device-test` runs it after
    the smoke test from the newest GitHub release. First run: 4.0.0 (schema 2)
    to this build (schema 4), all 10 checks passed on an API 34 emulator.

68. **Remember the cross-references of a library.** Measured first: one callers
    question on a 7 MB arm64 library cost 34 ms on a desktop, most of it
    reading the export stubs and symbols again, the rest one pass over the code.
    Both are now kept per image content and patch revision
    (`src/xref_index.rs`): every direct branch by target, plus the symbol bounds
    and export stubs. The index builds on the first question, and the app builds
    it right after opening. Twenty questions: 0.73 s → 0.06 s. A test compares
    it with the scan on four architectures.

66. **Saved emulator runs.** Every finished run is kept with its inputs in a
    `runs` table (newest 10 per function, dropped with the file's session;
    `viewmodel/EmulationRuns.kt`). The panel lists them to run again or load,
    and compares two side by side (`compareRuns`), also the newest with the one
    before.

65. **Read a crash report.** Tombstone and logcat frames are read
    (`src/crash.rs`, `read_crash`), matched to the open library by GNU build ID
    or else by name, and named by function and offset; another build of the
    same library is reported, not matched. The Emulate pane's Crash Report
    dialog opens each frame's code or its Path.

64. **Search all the code.** Text in the decompiled code, an instruction, a
    number or calls to an import, through every function, in batches on a copy
    of the library (`src/code_export/search.rs`, `search_code`); the Analysis
    screen's Search tab shows the places as they are found, stops at once and
    opens each in the code.

63. **Edit Java and Kotlin code.** Return a fixed value, replace a constant of
    the same size (or a string the DEX holds), turn an `if` round. The edits
    keep the code's size, so the DEX is changed in place and its checksum and
    SHA-1 written again (`src/dex_patch.rs`); the package screen previews and
    keeps them, and Rebuild App replaces every changed DEX in one build. Checked
    with ART's verifier through `dalvikvm` on the phone.

62. **Rename variables and set types in decompiled code.** The engine keeps
    the names and types per function and writes them into every listing, from
    Ghidra or the in-house decompiler (`decompiler/variables.rs`,
    `rename_variable`); the app stores them in a `variables` table, exports
    them with the notes and opens a card when a variable is tapped.

61. **Carry work over to a new version of a library.** `diff_builds` pairs the
    functions; names move to the partner, bookmarks keep their offset in an
    unchanged function and go to the start of a changed one, and each match
    says how sure it is (`viewmodel/CarryOver.kt`, `ui/screens/CarryOverSheet.kt`).

60. **Import notes.** Recent Files reads a notes export back, lists what it
    adds and changes, and merges it in one transaction; a file not opened yet
    keeps the notes for when it is (`viewmodel/NotesImport.kt`,
    `viewmodel/RecentFiles.kt`, `core/db/WorkspaceStore.kt`).

70. **Update notifications.** Opt-in, daily or weekly, from a JobScheduler job
    that needs a network and survives a reboot; each version is announced once
    and a conditional request keeps GitHub's limit (`core/UpdateNotifications.kt`,
    `ui/components/SettingsDialog.kt`).

71. **Install an update from the app.** The release APK is downloaded, its hash
    compared with `SHA256SUMS` and GitHub's digest, its package, version and
    signer checked against the installed app, and Android's installer asked
    (`core/UpdateDownload.kt`, `core/AndroidUpdateSteps.kt`,
    `viewmodel/UpdateInstaller.kt`).

### 3.6.0

50. **Hermes edits that last.** They are kept in the patch journal, made again
    when the bundle is opened, exported with the notes, and the last one can be
    taken back (`viewmodel/HermesEdits.kt`). An edit over 1 MB compressed lasts
    until the bundle is closed, and the screen says so.

51. **Search the whole file in the Hex tab.** Bytes with wildcards or text, in
    everything the library maps, up to 1000 matches to step through
    (`src/pattern.rs`, shared with `find_pattern`).

42. **Shell and Kotlin style checks (the rest of the item).** ShellCheck runs
    over every script and ktlint over the app, both in CI (`.shellcheckrc`,
    `.editorconfig`). The app was formatted once with `ktlintFormat`.

48. **The signature crates moved together.** `rsa` 0.10, `p256`, `p384` and
    `p521` 0.14, `sha1` and `sha2` 0.11, `rand` 0.10. `signing.rs` passes its
    own limits, so 512 to 16384 bit RSA keys are still checked; OpenSSL made the
    signatures the test uses. hermes-decomp takes the same hash crates.

52. **Names in decompiled code that can be tapped.** Open the function, rename
    it, note something or see who uses it; the title of the function on screen
    offers the same (`viewmodel/CodeNames.kt`, `ui/screens/CodeNameDialog.kt`).
    Imports have no address and stay plain text.

58. **Notes on functions and bookmarks.** Written from the same dialog, shown
    above the code and in the bookmark list. A note bookmarks its function.

53. **A Security tab for a library.** Beside Strings and Emulate: packer, root,
    emulator, debugger and cipher findings, and entropy per section; a row opens
    the hex view (`viewmodel/SecurityCheck.kt`, `ui/screens/SecurityScreen.kt`).

54. **A Components tab for a package.** Filtered by kind, reach, name, link or
    authority; a row shows who can start it and opens its class
    (`ui/screens/PackageDeclared.kt`, `src/package_report.rs`).

56. **A Resources tab for a package.** By name, id or type, with references,
    styles and arrays spelled out, over all splits.

55. **Every installed app in the picker.** With a search field and the system
    apps apart (`core/InstalledApp.kt`, `ui/screens/InstalledAppsDialog.kt`);
    needs `QUERY_ALL_PACKAGES`.

57. **All the emulation inputs in the app.** A buffer, Java strings and objects,
    a call to make first, and the app a Context answers for, behind More Inputs
    (`viewmodel/EmulationForm.kt`, `ui/components/EmulationInputs.kt`).

59. **Rebuild an app with a changed library or bundle.** The other members keep
    their bytes, all splits are signed with a key from the Android Keystore, and
    Android asks before it installs or removes anything (`core/ApkRewriter.kt`,
    `core/ApkBuilder.kt`, `core/PackageInstall.kt`, `viewmodel/ApkRebuilder.kt`).

### 3.5.0

15. **Text fields on `TextFieldState`.** Every `BasicTextField` uses it. The
    eight search and filter fields are one, `FilterField` in
    `ui/theme/Components.kt`; `rememberReportingFieldState` is for text that a
    state holder has to know.
36. **Tablet, foldable and keyboard workflow.** `AppShell.kt` puts the
    navigation in a rail from 600 dp and the code beside the lists from
    840 dp; phones keep their layout in both orientations. Ctrl shortcuts are
    routed in `viewmodel/KeyCommands.kt`, and rows are picked with
    `ui/RowSelection.kt`.
37. **Workspace and recent-file management.** The Recent Files sheet pins,
    renames, opens and removes files, clears or exports what was noted in one,
    and shows and frees the space their copies take
    (`viewmodel/RecentFiles.kt`, `core/InputShelf.kt`). Files with names,
    bookmarks or patches are no longer dropped after five others. The
    `script.json` of a Unity library is kept with them.
23. **Richer tool contracts.** Titles, fixed values and examples in
    `tools/list` (`src/mcp/contracts.rs`), an error for an argument a tool does
    not have, and `elftrace-mcp --schemas`, which prints the tools with closed
    reply schemas for client generators. `tools/list` keeps them open.
4. **MCP resources and prompts.** Resources for the open file, the unsaved
   patches of a session or workspace and every plugin manifest, and five
   prompts: triage of an app, a library and a bundle, one function, and two
   builds (`src/mcp/offer.rs`).
42. **Lint and documentation gates (part).** CI fails on any Android lint
    finding (`lint` in `app/build.gradle.kts` lists what is off and why), and
    `.github/dependabot.yml` proposes updates every week. ShellCheck and a
    Kotlin style checker are still open above.
43. **Publish the desktop MCP server too.** The `desktop` job of `build.yml`
    packs `elftrace-mcp` with Ghidra's decompiler (built from the tagged
    source), plugins and signatures for Linux and macOS
    (`tools/build_desktop.sh`), tests each archive as unpacked
    (`tools/desktop_smoke.py`), and the release attaches them with checksums.
    The engine finds its files beside itself (`src/install.rs`). No Windows
    build: the helper processes and the library loading are POSIX.
10. **More signature libraries.** OpenSSL, BoringSSL and the Flutter engine,
    from `tools/build_signature_libs.sh` with pinned references, matched by
    whole bodies and by callers (`src/signatures.rs`) and named from the app
    (`FunctionIdentifier.kt`, `IdentifySheet.kt`). Unity publishes no engine
    with symbols; `build_signatures` works on an editor's `libunity.sym.so`.
29. **Hermes: newer bytecode tables and bundle tooling.** The v98 and v99
    tables match the released compilers. `tools/check_hermes_version.py`
    compares them with the sources of each compiler on npm every night
    (`fuzz.yml`), and `tests/hermes_tables_tests.rs` opens a bundle of every
    version. v100 exists only on Hermes' development branch, so there is no
    table for it yet. `src/diff/hermes.rs` compares bundles,
    `HermesBundle::preview_string` shows what a string edit changes
    (`HermesStringEditor.kt`), and `src/code_export/bundle.rs` writes JavaScript
    with a source map, one entry per function.
27. **Assembler support for ARM32/Thumb and x86.** `src/assembler/` encodes
    integer, load/store and branch instructions for arm64, ARM, Thumb, x86 and
    x86-64 in the syntax the listing prints. `tests/assembler_tests.rs` checks
    it against the NDK's assembler and against the listings of the fixtures.
    Patches for one instruction (which way a branch goes, a call left out) come
    from `patcher::patch_ideas`, and the app's Assemble dialog shows the result
    before it is written. Floating point and vector instructions need hex bytes.
24. **Structured decompilation for ARM32 and x86.** Switches are found by
    following values instead of matching instructions
    (`structuring/jumptable.rs`), so A32, Thumb, x86-64, i386 and Clang's packed
    arm64 tables work, with one table inside another. `tests/switch_tests.rs`
    and the round-trip tests cover them. Ghidra gets a table only for a switch
    it gives up on: handing it all of them made its output worse.
39. **Expand the emulator suite and publish evidence.** The device job checks
    replies against their published schemas, `server_status`, the DEX and
    Hermes tools, home-folder plugins, path confinement and progress over SSE,
    then drives the package screen and the Plugins tab (`tools/device_ui.py`).
    The emulator image is cached, and a release carries the JSON results.
40. **Coverage-guided fuzzing.** `elftrace-core/fuzz/` has a `cargo-fuzz`
    target for each parser of an untrusted file (ELF, ZIP and signing block,
    AXML, `resources.arsc`, DEX, Hermes); `.github/workflows/fuzz.yml` runs
    them nightly and keeps the corpus. Crashers become fixtures that
    `tests/hostile_input_tests.rs` replays.
26. **Richer emulator stubs and execution traces.** Syscalls, memory mapping,
    threads and time in `src/emulator/system.rs`, Java fields in
    `src/emulator/fields.rs`, and `instruction_trace` and `memory_diff`.
22. **Queue status and per-call deadlines.** `timeout_ms` on every tool that
    reads a file, and an ordered queue for the decompiler
    (`src/decompile_queue.rs`) shown in `server_status` and the activity panel.
25. **Batch decompile and export.** `export_code` and the export sheet of the
    Code tab (`src/code_export/`, `viewmodel/CodeExporter.kt`).
47. **Newer MCP revisions.** 2025-11-25, and 2026-07-28 without handshake or
    sessions (`src/mcp/stateless.rs`), beside the older ones on one endpoint.
    Edits are kept apart by a `workspace` handle where there is no session.
46. **Tests that skip must say so.** Every fixture is committed with its source,
    CI sets `ELFTRACE_NO_SKIP=1`, and the round-trip tests run the structured
    form too. What the tests found in the structurer is fixed: blocks are placed
    by the dominator tree (`structuring/place.rs`), with a proof in the tests.
45. **Deadlines that hold everywhere.** The in-house decompiler's passes stop at
    a cancel or the deadline, a wait for the one Ghidra helper ends with the
    caller's own budget (`request::lock_unless_stopped`), and deep nesting is
    structured in linear memory with a dominator tree.
44. **Kill a cancelled Hermes decompile.** hermes-decomp runs in a process of
    its own (`src/hermes_worker.rs`), kept while the bundle is open and killed
    by a cancel or a deadline. A crash in it costs one function, not the app.
30. **APK and DEX analysis in the app.** The package screen shows the signature
    verdict and key history, fingerprints, splits, anomalies, DEX files and
    libraries, and browses classes, methods, bytecode, strings and uses; a
    `native` method opens its function in the library. The engine reads the
    signer lineage and styles, arrays, plurals and attribute definitions.

### 3.4.0

Also the engine half of 30 (the DEX tools, split bundles and signature checks) and the
fixed mutation tests of 40.

28. **Function similarity and build diff.** `diff_builds` compares two builds
    of one library: functions match on stable names, exact bodies, basic-block
    hashes and string/call sets, and rows are ordered changed → added →
    removed → unchanged. A matched row carries a bounded side-by-side listing
    and the app's Compare Builds sheet shows the same report. Touch
    `src/diff/`, `src/signatures.rs`, `src/mcp.rs`, `src/jni_bridge.rs`,
    `ui/screens/BuildDiffSheet.kt`, `viewmodel/ELFTraceViewModel.kt`.

35. **Cancel and progress in the app's own decompile/emulate screens.** Long
    native calls now take a cancellation token: the emulator stops on a block
    hook, the Ghidra and Hermes helpers see the same request state as MCP, and
    the app's Decompile/Emulate/Hermes screens show elapsed time and a Cancel
    button while the in-house preview stays visible. Touch `src/request.rs`,
    `src/jni_bridge.rs`, `src/emulator.rs`, `viewmodel/ELFTraceViewModel.kt`,
    `DecompileScreen.kt`, `HermesCodeScreen.kt`.

31. **Ghidra throughput and health.** The Ghidra bridge caches annotated
    listings in a bounded LRU keyed by image identity (path, globally unique
    revision, content id, symbol edition, helper generation), address, name
    and mode options; the helper forwards progress lines from the adapter's
    `ghidra_set_progress` callback and its own stages, drains stderr into a
    bounded tail with restarts in `server_status`, and `decompile` takes a
    `timeout_ms` budget that covers sync wait and kills a hung helper without
    discarding an idle one for an already-spent deadline. Touch
    `src/ghidra.rs`, `src/ghidra_helper.rs`, `src/bin/elftrace_decomp.rs`,
    `tools/ghidra-decompiler/`, `src/mcp.rs`, `src/request.rs`,
    `src/elf_parser.rs`.

2. **Per-client sessions keyed by `Mcp-Session-Id`.** `initialize` over HTTP
   creates a session and returns `Mcp-Session-Id`; each session has its own
   cache view over a shared base parse and its own request-id namespace.
   `DELETE /mcp` ends a session (cancelling its calls), unknown ids get 404,
   and the default session keeps stdio and session-less clients working.
   Touch `src/mcp.rs`, `src/request.rs`.

32. **Open files from other apps.** `ACTION_VIEW` / `ACTION_SEND` filters for
    `.so`, `.apk` and `.hbc` hand the URI from `MainActivity` to `HomeScreen`,
    which imports it through `InputCache` and the ViewModel (Hermes also
    recognised by header magic); a `FileProvider` over `cache/` backs Share in
    the open-file menu. Touch `AndroidManifest.xml`, `MainActivity.kt`,
    `HomeScreen.kt`, `core/InputCache.kt`, `viewmodel/ELFTraceViewModel.kt`.

33. **Stream Hermes bundles into native memory.** `HermesBundle::open_path`
    maps the file with `RawImage`, the parser's duplicate `raw_bytes` copy is
    dropped until a patch needs it, and the app opens bundles by path through
    `hbcOpenPath0`. Touch `src/jni_bridge.rs`, `src/hermes.rs`,
    `core/HermesBridge.kt`, `viewmodel/ELFTraceViewModel.kt`.

### 3.3.0

6. **Expand `~` in tool paths.** `~` and `~/x` expand like the home-folder
   setting (`/storage/emulated/0` on the phone, `$HOME` on a desktop build)
   before confinement, instead of becoming a literal `~` folder.
14. **Server status in the UI.** The MCP dialog shows running calls (elapsed
    time, progress) and the files the sessions hold, from `mcpStatus`'s
    `activity`.
16. **`try_compile` in `accuracy_tests.rs`** stops after the first compiler
    that accepts the code.
17. **Reproducible engine builds.** `build.rs` records rustc, target,
    profile, NDK, cargo-ndk and the hermes-decomp commit; `server_status`
    (`build`) and `elftrace-mcp --version` report them.
19. **Complete the HTTP transport.** Chunked bodies under the 16 MiB cap,
    `501`/`415`/`431`/`400` for unsupported or malformed requests, caps on
    concurrent connections (64) and idle SSE streams (8) with `503`, and a
    test per status.
20. **Keep the parsed sessions when settings change.** The in-app server
    keeps one `Host` across listener restarts; tested patch-then-restart.
21. **Cancel and report progress in whole-bundle scans.** Hermes string-xref
    and closure indexes, `discover_functions` and `identify_functions` check
    for a cancel and report progress; a cancelled index is not cached.
34. **Backup rules and token hygiene.** Backup and device transfer exclude the
    `mcp_server` preferences; NEW TOKEN rotates the token and restarts a
    server that requires it.
38. **One source of truth for the version.** `appVersion` in Gradle derives
    `versionCode`; `tools/check_version.py` gates CI on Cargo, Gradle, the
    changelog and the tag agreeing.
41. **Release provenance and checksums.** The release attaches `SHA256SUMS`
    for the APK and its native libraries and repeats it in the body.

### 3.2.0

5. **Make replies match the tool descriptions.** Every JSON tool publishes an
   `outputSchema` (`src/output_schema.rs`) and returns `structuredContent`;
   descriptions name only keys the reply has.
7. **Hermes robustness.** 122 of the 50,334 functions in a large Hermes test
   bundle panicked in hermes-decomp itself; a panic now falls back to HASM
   with a note. All 122 were one upstream bug (HBC v99's 36-byte large
   function header read as 37); the fix, pinned from the fork
   (SymbioticSec/hermes-decomp#36), makes all 122 decompile and drops the
   made-up exception handlers from 18,838 other functions.
18. **On-device test job.** The CI `device-test` job runs the smoke battery on
    an API 30 x86_64 emulator; it passed on the 3.2.0 push. Idea 39 extends it.
9. **More Ghidra architectures.** Sleigh specs for ARM32 and x86/x86-64 ship
   in `assets/sleigh` and the backend maps each machine to its language
   (`ARM:LE:32:v7`, `x86:LE:64:default`, `x86:LE:32:default`) with ARM32
   Thumb mode ranges and x86 PLT stub names. Idea 24 did
   the same for the in-house structuring pass.

### 3.1.0

1. **Cancellation and progress.** Each request runs on its own thread and
   handles `notifications/cancelled`; long loops check a cancel flag and send
   `notifications/progress` over SSE. The emulator part moved to idea 44.
2. **Discard a session (`close_file`).** Drops one cache entry with its
   unsaved patches. Per-client sessions remain open as idea 2 above.
3. **Paged replies instead of a byte cap.** `decompile`, `hbc_decompile` and
   `hbc_disasm` page by line (`line_offset` / `line_limit`), and `strings`
   pages matches with `offset` / `limit`.
8. **Run Ghidra in a separate process.** The helper contains decompiler
   crashes and allows a hard per-call timeout.
10. **Signature libraries (libc++).** libc++/libc++abi/libunwind signatures
    from three NDK releases ship with the app; more libraries remain open.
11. **Rhai host API.** `read_u8`, `read_bytes`, `function_at`, `callers` and
    `emulate` are registered; `docs/PLUGINS.md` lists the full API.
13. **User plugins in the home folder.** `<home>/plugins/*.json` load next to
    the bundled ones.
