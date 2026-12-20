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
- **Emulator cancel.** An emulator run cannot be cancelled mid-run (the
  Unicorn handle is not `Send`); runs are capped at 10 s. See idea 44.
- **In-process Ghidra.** Without the helper file (desktop builds,
  `ELFTRACE_DECOMP_INPROCESS=1`), a decompile notices a cancel only after it
  returns, and a crash in it still takes the process down.
- **Shared request ids.** Cancellation is keyed by the JSON-RPC id alone, and
  clients number their requests from 1, so a `notifications/cancelled` from
  one HTTP client also cancels another client's running call with the same
  id. Every client also sees every other client's unsaved patches. See
  idea 2.
- **Session cache.** Up to 8 parsed files stay cached; sessions with unsaved
  edits (or a running request) are kept beyond that, but past 16 entries the
  oldest is dropped even if edited.
- **Host tests.** CI installs `gcc-aarch64-linux-gnu`. Without it (as on the
  development machine), `tools/host_test.sh` provides NDK-clang shims.
- **Plugins tab.** Loading `<home>/plugins` in the app's Plugins tab is checked
  by compiling, not yet by a UI flow.
- **HTTP transport.** Every response closes the connection (no keep-alive),
  and compressed request bodies are refused (`415`) rather than decoded.

## Open, highest priority first

### High

2. **Per-client sessions keyed by `Mcp-Session-Id`.** `close_file` (3.1.0)
   discards a session, but every client still shares one cache and one
   request-id namespace: one client sees another's unsaved patches (the full
   Hermes run hit exactly this: function 2855 showed a string patched by an
   earlier run), and a cancel for id 3 stops every client's id 3. Issue a
   session id on `initialize`, scope the cache view and the cancel registry
   by it (keeping the shared parse underneath), and answer an unknown id
   with 404 so clients re-initialize. Touch `src/mcp.rs`, `src/request.rs`.
35. **Cancel and progress in the app's own decompile/emulate screens.** JNI
    calls run on the single native dispatcher with no cancel hook, so a large
    Ghidra or Hermes decompile leaves the Code tab waiting; expose a request
    token to JNI (the MCP `request` state already supports cancel/progress,
    and the Hermes worker now inherits it), show elapsed time and a Cancel
    button, and keep the in-house preview. Touch `src/request.rs`,
    `src/jni_bridge.rs`, `viewmodel/ELFTraceViewModel.kt`,
    `DecompileScreen.kt`, `HermesCodeScreen.kt`.
44. **Stop work that cannot be cancelled today.** Run hermes-decomp in the
    helper process (like Ghidra) so a cancelled Hermes decompile is killed
    instead of finishing in a background thread, and cancel an emulator run
    mid-way (an instruction-count hook that polls the request flag, since the
    Unicorn handle cannot move threads). Both are under Known limits. Touch
    `src/hermes.rs`, `src/ghidra_helper.rs`, `src/bin/elftrace_decomp.rs`,
    `src/emulator.rs`.
40. **Fuzzing and a regression corpus.** The hostile-input test mutates one
    valid ELF; add bounded fuzz targets for ELF section/symbol tables,
    APK/ZIP + `resources.arsc` + AXML, the DEX link parser and Hermes tables,
    run them nightly with a time budget, and commit minimized crashers as
    tests. A one-off 18,800-input mutation run over the APK, AXML, ARSC, DEX
    and Hermes parsers during the 2026-12 audit found no panic or hang; a
    standing job keeps it that way. Touch `elftrace-core/fuzz/`,
    `tests/hostile_input_tests.rs`, `.github/workflows/`.
39. **Expand the emulator suite and publish evidence.** The CI `device-test`
    job runs the smoke battery (`tools/device_smoke.py`). Port the manual
    targeted checks (output schema + `structuredContent`, `server_status`,
    HASM fallback, user plugins, cancel/progress, one Compose UI flow) to it;
    keep the emulator APK and captured JSON/logcat as release artifacts and
    cache the AVD image to stay inside the timeout. Touch
    `.github/workflows/build.yml`, `tools/device_smoke.py`.

### Medium

28. **Function similarity and build diff (includes idea 12).**
    `compare_functions`-style diffing between two versions of a library, which
    the reverse-engineering phase did by hand between 1.0.0 and 2.0.0. Exact
    prologue signatures miss small changes; combine basic-block hashing,
    string and call-reference sets to match functions across builds, report
    added/removed/changed functions, and show a side-by-side diff in the app.
    Expose as an MCP tool with a JSON schema. Touch `src/signatures.rs`, a new
    `src/diff.rs`, `src/mcp.rs`, app screen.
25. **Batch decompile, export and a function list project.** Decompile every
    named function in one helper session and export a text/JSON project (or
    the current function plus its callees), with cancellation and progress.
    This reuses the cached image the helper already holds and saves a round
    trip per function. Touch `src/mcp.rs`, `src/ghidra.rs`,
    `src/ghidra_helper.rs`, `app/.../DecompileScreen.kt`.
33. **Stream Hermes bundles into native memory.** `loadHermes` reads the
    whole bundle into a JVM `ByteArray` and `hbcOpen0` copies it again; add a
    native file-open/mmap path (like ELF's `RawImage`) so only the native
    session holds the bytes, cutting peak memory for 100 MB+ bundles. Touch
    `src/jni_bridge.rs`, `src/hermes.rs`, `core/HermesBridge.kt`,
    `viewmodel/ELFTraceViewModel.kt`.
32. **Open files from other apps.** Add `ACTION_VIEW` / `ACTION_SEND` intent
    filters and a `FileProvider` for `.so`, `.apk` and `.hbc` so a file manager
    or chat attachment opens straight into ELFTrace through `InputCache` and
    the ViewModel. Touch `AndroidManifest.xml`, `MainActivity.kt`,
    `HomeScreen.kt`, `core/InputCache.kt`.
31. **Ghidra throughput and health.** The helper holds one image and rebuilds
    it on every revision change; cache decompiled text per image key +
    address + options, stream progress while a function runs, expose helper
    restarts/stderr tail in `server_status`, and add a per-call timeout
    argument. Touch `src/ghidra.rs`, `src/ghidra_helper.rs`,
    `src/bin/elftrace_decomp.rs`, `tools/ghidra-decompiler/`.
22. **Queue status and per-call deadlines.** `lock_slot` waits a fixed 30 s
    on a busy file and the single Ghidra helper serializes every decompile;
    expose queue position in `server_status` (and the dialog's activity
    panel), let a client pass a timeout that covers the wait, and report
    which file is next behind the helper. Touch `src/mcp.rs`,
    `src/request.rs`, `src/ghidra_helper.rs`.
26. **Richer emulator stubs and execution traces.** Packer and decryptor
    routines call common libc helpers and syscalls: add `malloc`/`free`/
    `realloc`, mutex/atomic stubs, `mmap`/`mprotect`/`madvise`/`ptrace`
    handling and more JNIEnv field/array calls; return a bounded instruction
    trace or block coverage and per-run memory diffs. Keep undo/cancel rules
    intact. Touch `src/emulator.rs`, `src/mcp.rs` (`emulate_function` args),
    `tests/emulator_tests.rs`.
24. **Structured decompilation for ARM32 and x86.** Jump-table recovery is
    AArch64-only (`recover` returns `None` for other machines) and most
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
30. **Deeper APK and DEX analysis.** Merge split APKs/XAPK sets by package,
    resolve manifest labels/themes through `resources.arsc`, add a DEX
    method/field browser that links Java declarations to native `Java_*` and
    `RegisterNatives` targets, and report signer lineage/rotation certificates.
    Touch `src/apk.rs`, `src/manifest.rs`, `src/resources.rs`, `src/link.rs`,
    `src/mcp.rs`, `app/.../HomeScreen.kt`.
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
    Kotlin, ShellCheck for `tools/*.sh`, a test that the README tool count
    matches `TOOL_NAMES.len()` and the docs' commands and links, and a
    dependency update bot for Cargo/Gradle/GitHub Actions. Touch
    `.github/workflows/build.yml`, `tests/mcp_tests.rs`, `tools/`.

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

## Done

Newest first within each release. Details are in `CHANGELOG.md`.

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
