# Roadmap

Development ideas for ELFTrace, open items first, ranked from highest to
lowest priority (correctness and safety first, then value for effort), then
the completed items. The numbers are stable IDs used by code comments and
`CHANGELOG.md` ("idea 24"); they are not ranks. Each item names the code it
touches.

hermes-decomp stays pinned to `FlyPhantomFly/hermes-decomp` until upstream
merges SymbioticSec/hermes-decomp#36; then pin upstream's merge commit.

## Known limits

- **Hermes cancel.** A cancelled `hbc_decompile` frees the client and the
  bundle, but hermes-decomp cannot be stopped mid-function: its `hbc-worker`
  thread keeps one core busy until the function is done (minutes for a large
  function such as #2604 in a 50,334-function test bundle). See idea 44.
- **In-process Ghidra.** Without the helper file (desktop builds,
  `ELFTRACE_DECOMP_INPROCESS=1`), a decompile notices a cancel or its
  timeout only after it returns, and a crash in it still takes the process
  down.
- **In-house decompiler deadline.** `timeout_ms` and a cancel stop Ghidra, but
  the in-house engine that answers when Ghidra cannot runs to its end first; a
  very deeply nested function can take far longer than the budget. A
  `decompile` that waits for another file's decompile also notices its own
  timeout only when that one is done.
- **Fixture-gated tests.** 28 Rust tests, most of `structuring_tests` among
  them, return early and count as passed when `test_fixtures/accuracy/` is
  missing, which is the case in CI. See idea 46.
- **Session cache.** Per client session, up to 8 parsed files stay cached;
  files with unsaved edits (or a running request) are kept beyond that, but
  past 16 entries the oldest is dropped even if edited. Up to 32 client
  sessions stay warm (128 hard cap, dropping the oldest even if edited); idle
  sessions are evicted when a new one initializes.
- **Host tests.** CI installs `gcc-aarch64-linux-gnu`. Without it (as on the
  development machine), `tools/host_test.sh` provides NDK-clang shims.
- **Plugins tab.** Loading `<home>/plugins` in the app's Plugins tab is checked
  by compiling, not yet by a UI flow.
- **HTTP transport.** Every response closes the connection (no keep-alive),
  and compressed request bodies are refused (`415`) rather than decoded.

## Open, highest priority first

### High

44. **Kill a cancelled Hermes decompile.** Run hermes-decomp in the helper
    process (like Ghidra) so a cancel ends it instead of leaving it to finish
    in a background thread (see Known limits). An emulator run already stops
    at its next basic block. Touch `src/hermes.rs`, `src/ghidra_helper.rs`,
    `src/bin/elftrace_decomp.rs`.
40. **Coverage-guided fuzzing.** `tests/hostile_input_tests.rs` runs a fixed
    set of mutations over ELF, ZIP, AXML, `resources.arsc`, DEX and Hermes
    fixtures on every test run. Still wanted: `cargo-fuzz` targets for the
    same parsers, run nightly with a time budget, with minimized crashers
    committed as tests. Touch `elftrace-core/fuzz/`,
    `tests/hostile_input_tests.rs`, `.github/workflows/`.
39. **Expand the emulator suite and publish evidence.** The CI `device-test`
    job runs the smoke battery (`tools/device_smoke.py`). Port the manual
    targeted checks (output schema + `structuredContent`, `server_status`,
    HASM fallback, user plugins, cancel/progress, one Compose UI flow) to it;
    keep the emulator APK and captured JSON/logcat as release artifacts and
    cache the AVD image to stay inside the timeout. Touch
    `.github/workflows/build.yml`, `tools/device_smoke.py`.

45. **Deadlines that hold everywhere.** Check the budget and the cancel flag in
    the in-house decompiler's passes and while waiting for the Ghidra helper
    (see Known limits). Touch `src/decompiler/`, `src/ghidra.rs`,
    `src/ghidra_helper.rs`, `src/request.rs`.
46. **Tests that skip must say so.** Replace the missing accuracy fixtures with
    small committed ones built from `tests/fixtures_src/`, and make CI fail
    when a test skips itself. Touch `tests/{structuring,accuracy,audit,ladder}_tests.rs`,
    `.github/workflows/build.yml`.

### Medium

47. **Newer MCP revisions.** The server speaks up to 2025-06-18. Revision
    2026-07-28 drops the `initialize` handshake and sessions, puts the protocol
    version in each request's `_meta`, and adds `server/discover`. Serve it
    beside the current one, chosen by how the client opens, and map
    `Mcp-Session-Id` state (patches, renames) to something explicit. Touch
    `src/mcp.rs`, `tests/transport_session_tests.rs`.
25. **Batch decompile, export and a function list project.** Decompile every
    named function in one helper session and export a text/JSON project (or
    the current function plus its callees), with cancellation and progress.
    This reuses the cached image the helper already holds and saves a round
    trip per function. Touch `src/mcp.rs`, `src/ghidra.rs`,
    `src/ghidra_helper.rs`, `app/.../DecompileScreen.kt`.
22. **Queue status and per-call deadlines.** `decompile` takes a `timeout_ms`
    that covers its wait; every other tool still waits a fixed 30 s on a busy
    file. Give them the same argument, and show the queue position behind the
    single Ghidra helper in `server_status` and the dialog's activity panel.
    Touch `src/mcp.rs`,
    `src/request.rs`, `src/ghidra_helper.rs`.
26. **Richer emulator stubs and execution traces.** Packer and decryptor
    routines call common libc helpers and syscalls: add `malloc`/`free`/
    `realloc`, mutex/atomic stubs, `mmap`/`mprotect`/`madvise`/`ptrace`
    handling and more JNIEnv field/array calls; return a bounded instruction
    trace or block coverage and per-run memory diffs. Keep undo/cancel rules
    intact. Touch `src/emulator.rs`, `src/mcp.rs` (`emulate_function` args),
    `tests/emulator_tests.rs`.
24. **Structured decompilation for ARM32 and x86.** Jump-table recovery is
    AArch64-only (`recover` returns `None` for other machines; elsewhere an
    indirect jump is written as `__asm__`, see `rt_switch` in
    `tests/roundtrip_tests.rs`) and most
    structuring tests pin AArch64 output. Add ARM32 Thumb and x86 switch-table
    patterns, widen the structuring test matrix, and compare results against
    the Ghidra helper on the x86/ARM32 fixtures. Touch
    `src/decompiler/structuring/{jumptable,regions,emit}.rs`,
    `src/decompiler/lifters/*`, `tests/structuring_tests.rs`.
27. **Assembler support for ARM32/Thumb and x86.** `assemble` and
    `assemble_instruction_for` encode AArch64 mnemonics only (other
    architectures get a clear error and accept raw hex); add
    architecture-aware encoding (or an optional keystone backend) and grow
    the app's patch presets beyond `nop`/`ret`. Touch `src/patcher.rs`,
    `src/disasm.rs`, `app/.../DisasmScreen.kt`.
29. **Hermes: newer bytecode tables and bundle tooling.** The supported table
    tops out at the bundled hermes-decomp version; track upstream HBC versions
    and add a fixture per table so a new React Native release fails a test
    instead of the app. Add bundle diff (function/string tables), xref-aware
    string editing preview, and optional source-map emission. Touch
    `elftrace-core/Cargo.toml`, `src/hermes.rs`, `src/hermes.rs` tests,
    `app/.../HermesCodeScreen.kt`.
10. **More signature libraries.** libc++/libc++abi/libunwind signatures from
    three NDK releases ship since 3.1.0. Still wanted: OpenSSL/BoringSSL, the
    Flutter engine and Unity, which need reference builds with symbols, so
    stripped binaries come back with names. Touch `tools/build_signature_libs.sh`,
    `app/src/main/assets/signatures/`.
43. **Publish the desktop MCP server too.** The same engine builds an
    `elftrace-mcp` binary with stdio and HTTP transports; build Linux and
    macOS (and optionally Windows) binaries in the release job, document how
    to connect a desktop client, and keep the APK and desktop binaries on one
    version tag (`tools/check_version.py` already gates the tag). Touch
    `.github/workflows/build.yml`, `elftrace-core/src/bin/elftrace-mcp.rs`,
    `README.md`.
42. **Lint and documentation gates.** Add `ktlint` or Detekt for the app
    Kotlin, ShellCheck for `tools/*.sh`, and a dependency update bot for
    Cargo/Gradle/GitHub Actions. (`tests/mcp_tests.rs` already checks the
    README tool count and the documents' links.) Touch
    `.github/workflows/build.yml`, `tools/`.

### Low

4. **MCP resources and prompts.** Expose the open file, saved patches and
   plugin manifests as `resources/*`, and recipes such as "triage this APK"
   as `prompts/*`. Touch `src/mcp.rs`.
23. **Richer tool contracts.** `output_schema.rs` deliberately publishes open
    objects; add `title`, per-tool `examples` and accept a strict mode
    (`additionalProperties: false` for stable shapes) generated from the same
    compact table, so clients can generate typed callers. Touch
    `src/output_schema.rs`, `tests/output_schema_tests.rs`.
37. **Workspace and recent-file management.** `InputCache` keeps five files
    and `WorkspaceStore` trims rows silently; add a screen to pin/rename/open
    recent files, clear/export renames, bookmarks and the patch journal, and
    report cache size. Touch `core/db/WorkspaceStore.kt`,
    `core/InputCache.kt`, `ui/screens/HomeScreen.kt`.
36. **Tablet, foldable and keyboard workflow.** Extend `WindowLayout.kt` into
    list-detail panes on wide windows, support external-keyboard shortcuts
    (search, back, go-to-address, copy/patch) and multi-select rows in lists;
    keep the existing window-size tests passing. Touch `MainActivity.kt`,
    `ui/WindowLayout.kt`, `ui/screens/*`.
15. **Move text fields to `TextFieldState`.** The String-based
    `BasicTextField(value, onValueChange)` is still used in seven screens
    (`DecompileScreen`, `EmulateScreen`, `HermesCodeScreen`, `HermesFiles`,
    `HomeScreen`, `PluginsScreen`, `StringsScreen`). It builds without
    warnings on Compose 2026.11.01, but the state-holder overload removes the
    state-sync boilerplate; migrate while it is still a small change.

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
    `src/diff.rs`, `src/signatures.rs`, `src/mcp.rs`, `src/jni_bridge.rs`,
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
   Thumb mode ranges and x86 PLT stub names. The in-house structuring pass is
   still AArch64-focused; see idea 24.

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
