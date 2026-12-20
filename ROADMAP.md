# Roadmap

Ideas found while reverse engineering 2.0.0 and building 3.x, ordered by
value for effort. Each one names the code it touches.

**Done in 3.1.0:** 1, 2, 3, 8, 10 (libc++ only), 11, 13. **Done in 3.2.0:**
5, 7 (the fallback, plus hermes-decomp pinned to the fork with the v99 fix),
18 (the CI emulator job ran and passed). **Also done:** 9 (Ghidra language and
test support for ARM32 and x86/x86-64). hermes-decomp stays pinned to
`FlyPhantomFly/hermes-decomp` until upstream merges SymbioticSec/hermes-decomp#36;
then pin upstream's merge commit. See `CHANGELOG.md`. Still open from those items:
per-client sessions keyed by `Mcp-Session-Id` (2), signature libraries
beyond libc++ (10: BoringSSL, the Flutter engine and Unity need reference
builds with symbols), cancelling an emulator run mid-way (1), and running
hermes-decomp in the helper process so a cancelled Hermes decompile stops
instead of finishing in a background thread.

## Known limits

- **Hermes cancel.** A cancelled `hbc_decompile` frees the client and the
  bundle, but hermes-decomp cannot be stopped mid-function: its `hbc-worker`
  thread keeps one core busy until the function is done (minutes for a large
  function such as #2604 in a 50,334-function test bundle).
- **Emulator cancel.** An emulator run cannot be cancelled mid-run (the
  Unicorn handle is not `Send`); runs are capped at 10 s.
- **In-process Ghidra.** Without the helper file (desktop builds,
  `ELFTRACE_DECOMP_INPROCESS=1`), a decompile notices a cancel only after it
  returns, and a crash in it still takes the process down.
- **Host tests.** CI installs `gcc-aarch64-linux-gnu`. Without it (as on the
  development machine), `tools/host_test.sh` provides NDK-clang shims.
- **Plugins tab.** Loading `<home>/plugins` in the app's Plugins tab is checked
  by compiling, not yet by a UI flow.
- **Settings restart.** Changing the MCP port, token switch or home folder
  starts a fresh listener with an empty `Host` cache, so unsaved MCP patches
  and renames are dropped. The app's own patch journal is separate and
  survives.
- **HTTP transport.** Request bodies need `Content-Length`; chunked or
  compressed bodies are not decoded. Each open `GET /mcp` SSE stream and each
  connection holds a thread, with no cap on concurrent connections.

## MCP server

1. **[done 3.1.0] Cancellation and progress.** Since 3.0.0 each request runs on its own
   thread. Handling MCP `notifications/cancelled` would need a cancel flag
   checked by the long loops: hermes-decomp's per-function pass, the
   emulator's instruction budget, Ghidra calls between functions. Sending
   `notifications/progress` over the SSE stream would show which function a
   long call has reached. This would also let a client stop a long call such
   as decompiling function 2604, which currently runs for many minutes.
   Remaining: the emulator still cannot be cancelled mid-run.
2. **[done 3.1.0: `close_file`] Discard a session.** Patched ELF images and
   Hermes sessions live until the process ends, and any client sees another
   client's unsaved patches. The full Hermes run hit exactly this: function
   2855 showed a string patched by an earlier run. A tool that drops one cache
   entry (`Cache::remove`) fixes it; per-client sessions keyed by
   `Mcp-Session-Id` would go further.
3. **[done 3.1.0] Paged replies instead of a byte cap.** `decompile`,
   `hbc_decompile` and `hbc_disasm` page by line (`line_offset` /
   `line_limit`), and `strings` pages matches with `offset` / `limit`, so a
   2 MB function or a large string table comes back in pieces that fit a
   model's context.
4. **MCP resources and prompts.** Expose the open file, saved patches and
   plugin manifests as `resources/*`, and recipes such as "triage this APK"
   as `prompts/*`.
5. **[done 3.2.0] Make replies match the tool descriptions.** `hbc_info` has no `file` key,
   `hbc_functions` / `hbc_strings` return `functions` / `strings` rather than
   `items`, and `hbc_decompile` returns JavaScript. Fix the descriptions, or
   publish an `outputSchema` for each tool.
6. **Expand `~` in tool paths** the same way as in the home-folder setting
   (`McpServer.normalizeHomeFolder` maps `~` and `~/x` to `/storage/emulated/0`).
   In `resolve_path` a `~/x` argument currently becomes a literal `~` directory
   inside the home folder, and a desktop build writes it relative to the cwd.

## Analysis

7. **[done 3.2.0] Hermes robustness.** 122 of the 50,334 functions in a large
   Hermes test bundle panic in hermes-decomp itself (the reference CLI fails
   the same way; one of them is BTreeMap "range start is greater than range
   end"). Fix upstream, or fall back to disassembly with a note when the
   decompiler panics. The fallback is in. All 122 are one upstream bug (HBC
   v99's 36-byte large function header read as 37); the fix makes all 122
   decompile and drops the made-up exception handlers from 18,838 other
   functions. It is pinned from the fork since 3.2.0
   (SymbioticSec/hermes-decomp#36); when upstream merges it, pin upstream's
   merge commit.
8. **[done 3.1.0] Run Ghidra in a separate process.** `ghidra_open` does not check its
   arguments, and a decompiler fault takes down the whole app. A small helper
   process (or an isolated service) would contain crashes and allow a hard
   per-call timeout.
9. **[done] More Ghidra architectures.** Sleigh specs for ARM32 and x86/x86-64
   ship in `assets/sleigh` and the backend maps each machine to its language
   (`ARM:LE:32:v7`, `x86:LE:64:default`, `x86:LE:32:default`) with ARM32 Thumb
   mode ranges and x86 PLT stub names. Fixture tests pin the XML language,
   Thumb bit masking and i386/x86-64 stubs. The in-house structuring pass is
   still AArch64-focused; see idea 24.
10. **[libc++ done 3.1.0; more open] Signature libraries.** libc++/libc++abi/
    libunwind signatures from three NDK releases ship with the app. Still
    wanted: signatures for common Android libraries (OpenSSL/BoringSSL, the
    Flutter engine, Unity), so stripped binaries come back with names.
11. **[done 3.1.0] Rhai host API.** Scripts already had 18 functions; the
    missing script helpers (`read_u8`, `read_bytes`, `function_at`, `callers`,
    `emulate`) are registered now. `docs/PLUGINS.md` lists the full API.
12. **Diff two builds.** `compare_functions`-style diffing between two versions
    of a library (match by signatures, then report changed bodies). This is
    what the reverse-engineering phase did by hand between 1.0.0 and 2.0.0.

## App

13. **[done 3.1.0] User plugins in the home folder.** Load `<home>/plugins/*.json` next to the
    bundled ones, so a user or an agent can add rules without rebuilding.
14. **Server status in the UI.** Show running requests, the busy file and
    elapsed time. 3.1.0 added the `server_status` tool with exactly this
    data; the UI still has to show it.
15. **Move text fields to `TextFieldState`.** The String-based
    `BasicTextField(value, onValueChange)` is still used in seven screens
    (`DecompileScreen`, `EmulateScreen`, `HermesCodeScreen`, `HermesFiles`,
    `HomeScreen`, `PluginsScreen`, `StringsScreen`). It builds without
    warnings on Compose 2026.11.01, but the state-holder overload removes the
    state-sync boilerplate; migrate while it is still a small change.

## Build and CI

16. **Fix `try_compile` in `accuracy_tests.rs`.** It does not stop after the
    first compiler that succeeds, so it always also needs
    `clang --target=aarch64-linux-gnu` with glibc headers.
17. **Reproducible engine builds.** Record the Rust, NDK and cargo-ndk
    versions in the APK, for example in `serverInfo` or an asset. 2.0.0 had
    to be dated from its notes section.
18. **[done 3.2.0] On-device test job.** The CI `device-test` job runs the
    smoke battery (`tools/device_smoke.py`) on an API 30 x86_64 emulator and
    passed on the 3.2.0 push. The fuller device batteries and UI flows used
    during development are still run by hand; porting them to CI would catch
    regressions like 2.0.0's service-start bug before release. See idea 39.

## More improvement ideas

### MCP server

19. **Complete the HTTP transport.** `read_http_request` only reads a
    `Content-Length` body, so a chunked upload arrives as an empty request;
    add chunked decoding with the same 16 MiB cap, reject unknown transfer
    encodings with a clear status, cap concurrent connections and long-lived
    SSE streams, and add a test for each status code. Touch `src/mcp.rs`.
20. **Keep the parsed sessions when settings change.** `serve_listener`
    creates a new `Host`, so changing the port, token switch or home folder
    drops unsaved MCP patches and renames. Pass an owned or shared `Host` into
    `start_server` / `serve_listener` so only the socket changes; test the
    patch-then-restart flow in `tests/mcp_tests.rs`.
21. **Cancel and report progress in whole-bundle scans.** `build_string_xrefs`
    and `build_closure_edges` iterate every function, and `identify_functions`
    / `discover_functions` scan whole images, without `request::check()` or
    progress. Check cancellation periodically (drop a partial `OnceCell`
    index on cancel) and report functions processed so a large bundle can be
    stopped. Touch `src/hermes.rs`, `src/signatures.rs`, `src/discovery.rs`.
22. **Queue status and per-call deadlines.** `lock_slot` waits a fixed 30 s
    on a busy file and the single Ghidra helper serializes every decompile;
    expose queue position in `server_status`, let a client pass a timeout that
    covers the wait, and report which file is next behind the helper. Touch
    `src/mcp.rs`, `src/request.rs`, `src/ghidra_helper.rs`.
23. **Richer tool contracts.** `output_schema.rs` deliberately publishes open
    objects; add `title`, per-tool `examples` and accept a strict mode
    (`additionalProperties: false` for stable shapes) generated from the same
    compact table, so clients can generate typed callers. Touch
    `src/output_schema.rs`, `tests/output_schema_tests.rs`.

### Analysis

24. **Structured decompilation for ARM32 and x86.** Jump-table recovery is
    AArch64-only (`recover` returns `None` for other machines) and most
    structuring tests pin AArch64 output. Add ARM32 Thumb and x86 switch-table
    patterns, widen the structuring test matrix, and compare results against
    the Ghidra helper on the x86/ARM32 fixtures. Touch
    `src/decompiler/structuring/{jumptable,regions,emit}.rs`,
    `src/decompiler/lifters/*`, `tests/structuring_tests.rs`.
25. **Batch decompile, export and a function list project.** Decompile every
    named function in one helper session and export a text/JSON project (or
    the current function plus its callees), with cancellation and progress.
    This reuses the cached image the helper already holds and saves a round
    trip per function. Touch `src/mcp.rs`, `src/ghidra.rs`,
    `src/ghidra_helper.rs`, `app/.../DecompileScreen.kt`.
26. **Richer emulator stubs and execution traces.** Packer and decryptor
    routines call common libc helpers and syscalls: add `malloc`/`free`/
    `realloc`, mutex/atomic stubs, `mmap`/`mprotect`/`madvise`/`ptrace`
    handling and more JNIEnv field/array calls; return a bounded instruction
    trace or block coverage and per-run memory diffs. Keep undo/cancel rules
    intact. Touch `src/emulator.rs`, `src/mcp.rs` (`emulate_function` args),
    `tests/emulator_tests.rs`.
27. **Assembler support for ARM32/Thumb and x86.** `assemble` and
    `assemble_instruction_for` encode AArch64 mnemonics only; accept raw hex
    everywhere but add architecture-aware encoding (or an optional keystone
    backend) and grow the app's patch presets beyond `nop`/`ret`. Touch
    `src/patcher.rs`, `src/disasm.rs`, `app/.../DisasmScreen.kt`.
28. **Function similarity and build diff (expands idea 12).** Exact prologue
    signatures miss small changes; combine basic-block hashing, string and
    call-reference sets to match functions across builds, report added/
    removed/changed functions, and show a side-by-side diff in the app. Expose
    as an MCP tool with a JSON schema. Touch `src/signatures.rs`, a new
    `src/diff.rs`, `src/mcp.rs`, app screen.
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
31. **Ghidra throughput and health.** The helper holds one image and rebuilds
    it on every revision change; cache decompiled text per image key +
    address + options, stream progress while a function runs, expose helper
    restarts/stderr tail in `server_status`, and add a per-call timeout
    argument. Touch `src/ghidra.rs`, `src/ghidra_helper.rs`,
    `src/bin/elftrace_decomp.rs`, `tools/ghidra-decompiler/`.

### App

32. **Open files from other apps.** Add `ACTION_VIEW` / `ACTION_SEND` intent
    filters and a `FileProvider` for `.so`, `.apk` and `.hbc` so a file manager
    or chat attachment opens straight into ELFTrace through `InputCache` and
    the ViewModel. Touch `AndroidManifest.xml`, `MainActivity.kt`,
    `HomeScreen.kt`, `core/InputCache.kt`.
33. **Stream Hermes bundles into native memory.** `loadHermes` reads the
    whole bundle into a JVM `ByteArray` and `hbcOpen0` copies it again; add a
    native file-open/mmap path (like ELF's `RawImage`) so only the native
    session holds the bytes, cutting peak memory for 100 MB+ bundles. Touch
    `src/jni_bridge.rs`, `src/hermes.rs`, `core/HermesBridge.kt`,
    `viewmodel/ELFTraceViewModel.kt`.
34. **Backup rules and token hygiene.** `allowBackup="true"` currently lets
    Android auto backup include the MCP token in SharedPreferences (and the
    workspace database). Add `dataExtractionRules` / `fullBackupContent` to
    exclude `mcp_server` (and optionally allowlist workspace data), and add
    token rotate/revoke controls in the MCP settings. Touch
    `AndroidManifest.xml`, `res/xml/*`, `core/McpServer.kt`,
    `McpServerDialog.kt`.
35. **Cancel and progress in the app's own decompile/emulate screens.** JNI
    calls run on the single native dispatcher with no cancel hook, so a large
    Ghidra or Hermes decompile leaves the Code tab waiting; expose a request
    token to JNI (the MCP `request` state already supports cancel/progress),
    show elapsed time and a Cancel button, and keep the in-house preview.
    Touch `src/request.rs`, `src/jni_bridge.rs`,
    `viewmodel/ELFTraceViewModel.kt`, `DecompileScreen.kt`,
    `HermesCodeScreen.kt`.
36. **Tablet, foldable and keyboard workflow.** Extend `WindowLayout.kt` into
    list-detail panes on wide windows, support external-keyboard shortcuts
    (search, back, go-to-address, copy/patch) and multi-select rows in lists;
    keep the existing window-size tests passing. Touch `MainActivity.kt`,
    `ui/WindowLayout.kt`, `ui/screens/*`.
37. **Workspace and recent-file management.** `InputCache` keeps five files
    and `WorkspaceStore` trims rows silently; add a screen to pin/rename/open
    recent files, clear/export renames, bookmarks and the patch journal, and
    report cache size. Touch `core/db/WorkspaceStore.kt`,
    `core/InputCache.kt`, `ui/screens/HomeScreen.kt`.

### Build and CI

38. **One source of truth for the version.** Derive `versionCode` from
    `versionName` with a patch digit (for example `major*10000 + minor*100 +
    patch`) or a table, and fail CI unless `Cargo.toml`, `app/build.gradle.kts`,
    the `v<version>` tag, the top `CHANGELOG.md` section and the release notes
    agree; also record the Rust/NDK/cargo-ndk versions in the APK (idea 17).
    Touch `app/build.gradle.kts`, `elftrace-core/Cargo.toml`,
    `.github/workflows/build.yml`, `tools/`.
39. **Expand the emulator suite and publish evidence.** Port the manual
    targeted checks (output schema + `structuredContent`, `server_status`,
    HASM fallback, user plugins, cancel/progress, one Compose UI flow) to
    `tools/device_smoke.py`; keep the emulator APK and captured JSON/logcat
    as release artifacts and cache the AVD image to stay inside the timeout.
    Touch `.github/workflows/build.yml`, `tools/device_smoke.py`.
40. **Fuzzing and a regression corpus.** The hostile-input test mutates one
    valid ELF; add bounded fuzz targets for ELF section/symbol tables,
    APK/ZIP + `resources.arsc` + AXML, the DEX link parser and Hermes tables,
    run them nightly with a time budget, and commit minimized crashers as
    tests. Touch `elftrace-core/fuzz/`, `tests/hostile_input_tests.rs`,
    `.github/workflows/`.
41. **Release notes and provenance from the repository.** The `release` job
    uploads the APK with no body, so GitHub generates notes; feed the matching
    `CHANGELOG.md` section plus SHA-256s of the APK and native libraries, and
    attach a checksum file. Touch `.github/workflows/build.yml`,
    `tools/` (small release-notes script).
42. **Lint and documentation gates.** Add `ktlint` or Detekt for the app
    Kotlin, ShellCheck for `tools/*.sh`, a test that the README tool count
    matches `TOOL_NAMES.len()` and the docs' commands and links, and a
    dependency update bot for Cargo/Gradle/GitHub Actions. Touch
    `.github/workflows/build.yml`, `tests/mcp_tests.rs`, `tools/`.
43. **Publish the desktop MCP server too.** The same engine builds an
    `elftrace-mcp` binary with stdio and HTTP transports; build Linux and
    macOS (and optionally Windows) binaries in the release job, document how
    to connect a desktop client, and keep the APK and desktop binaries on one
    version tag. Touch `.github/workflows/build.yml`,
    `elftrace-core/src/bin/elftrace-mcp.rs`, `README.md`.
