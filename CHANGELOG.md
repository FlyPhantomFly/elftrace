# Changelog

## Unreleased

### Build and release

- **The 3.2.0 GitHub release APK is replaced.** The one CI attached had
  versionCode 1 (CI set it to the run number) and was signed with the
  runner's throwaway debug key, so it could not update an installed 3.1.0.
  The replacement is built from the same source, versionCode 3200, signed
  with the key that signed 3.0.0 and 3.1.0, and checked on the phone (smoke
  7/7, 9/9 targeted checks). sha256: APK `95eb0be7…8d66c4c`,
  `libelftrace.so` `103870d7…6427521035`, `libelftrace_decomp.so`
  `06769b52…3e902f769`.
- CI keeps versionCode from `app/build.gradle.kts` and fails a build whose
  versionCode is below 3100. It restores both keys from repository secrets
  (`ELFT_RELEASE_KEYSTORE_B64`, `ELFT_RELEASE_KEYSTORE_PASS`,
  `ELFT_DEBUG_KEYSTORE_B64`); without them a tag gets no APK.
- **Release signing key.** Starting with 3.2.1, releases are signed with a
  dedicated ELFTrace key (`CN=ELFTrace`, SHA-256 `0fc9755f…b6afa0b3`)
  through APK Signature Scheme v3 key rotation. The lineage in
  `tools/signing/elftrace-lineage.bin`, signed once by the old key, lets
  Android 9 and newer update an installed 3.0.0 to 3.2.0 build in place and
  keep the app's data. The old key still signs v2 for Android 7 and 8, as
  rotation requires. The 3.2.0 APK on the Releases page predates this and is
  still signed with the old key only. `tools/sign_release.sh` signs locally
  and in CI.
- Tag releases come from a new `release` job that runs after the emulator
  smoke test passes. The emulator run now includes the cancel check.

## 3.2.0

Output schemas for the MCP tool replies, the Hermes decompiler fallback and
pinned v99 fix, plus development tooling and an APK test fixture.

### MCP server

- **Output schemas (roadmap #5).** Every tool whose reply is JSON (52 of
  53) publishes an `outputSchema` in `tools/list` and returns its reply as
  `structuredContent` as well as text (MCP 2025-06-18). `decompile` is the
  one text tool and its description now says so. Descriptions that named
  keys the replies do not have are fixed: `hbc_info` returns `path` (not
  `file`), `hbc_functions` / `hbc_strings` return `functions` / `strings`
  (not `items`), and `hbc_patch_string`, `apk_list` and `apk_extract` list
  every key they return. `tests/output_schema_tests.rs` calls every tool and
  fails on any key its schema does not declare.

### Hermes

- **Decompiler failures fall back to disassembly (roadmap #7).** When
  hermes-decomp fails or panics on a function, `hbc_decompile` (and the app's
  Code tab) returns the function's HASM, headed by a comment with the
  decompiler's message, instead of an error. The reply says
  `"decompiled": false` and gives the message in `note`. A cancel and an
  unknown id are still errors.
- **Cause found upstream and fix pinned.** All 122 failures in a
  50,334-function Hermes test bundle are one hermes-decomp bug: HBC v99
  shortened the out-of-line ("large") function header from 37 to 36 bytes,
  and hermes-decomp still reads 37, so every overflowed function takes the
  next header's first byte as its flags. In that bundle it gives 21,133
  functions exception handlers instead of the real 2,295, which adds
  spurious try/catch blocks to the output and, when a made-up range runs
  backwards, panics. `Cargo.toml` now pins `FlyPhantomFly/hermes-decomp` at
  `12bc1fa` (upstream `ad4c924` plus the 36-byte v99 header read), offered
  upstream as
  [SymbioticSec/hermes-decomp#36](https://github.com/SymbioticSec/hermes-decomp/pull/36)
  (issue #35). All 122 functions now decompile and the spurious try/catch
  blocks are gone. When upstream merges it, pin upstream's merge commit
  instead. The HASM fallback stays for any future decompiler failure.

### Development

- `tools/build_engine.sh` builds the arm64 engine and the Ghidra helper into
  `jniLibs` with CI's settings. `tools/host_test.sh` runs the Rust tests on a
  host without `gcc-aarch64-linux-gnu` (NDK-clang shims, fixture built once).
- `docs/TESTING.md`: build, host test and device procedures, and results per
  version. `ROADMAP.md` gained a "Known limits" section.
- `tests/fixtures/sample.apk` (built by `tests/fixtures_src/build-apk.sh`
  with aapt2): a small unsigned APK with a compiled manifest, resources, an
  icon, a dex and an arm64 library, so the `apk_*` tools have a fixture.

## 3.1.0

Covers roadmap items 1, 2, 3, 8, 10 (libc++ only), 11 and 13.

### MCP server

- **Cancellation.** `notifications/cancelled` stops a running `tools/call`:
  a wait on a busy file, a Hermes decompile, a batch APK scan, a plugin
  script and a Ghidra decompile all check for it and reply "cancelled by the
  client". The emulator is not interruptible (its runs are capped at 10 s).
  A cancelled Hermes decompile frees the client and the bundle, but
  hermes-decomp cannot be stopped mid-function, so its worker thread runs on
  in the background until the function is done.
- **Progress.** A `tools/call` that sends `params._meta.progressToken` with
  `Accept: text/event-stream` is answered as an SSE stream: a
  `notifications/progress` every second (work done and total where the tool
  counts them, seconds elapsed otherwise), then the response. If the client
  hangs up the call is cancelled. Clients that send neither get plain JSON
  as before.
- **`server_status`**: the running calls (id, tool, seconds, progress), the
  files held parsed and which call is using each, and where the decompiler
  runs.
- **`close_file`** drops the parsed copy of a file (ELF and Hermes) with
  its unsaved patches and renames, and reports what was thrown away.
  The 3.0.0 Hermes run showed why: a string patch from one run stayed in the
  server's session and changed the next run's output.
- **Paged replies.** `decompile`, `hbc_decompile` and `hbc_disasm` take
  `line_offset` / `line_limit`. A text over half the 16 MiB cap is paged
  automatically (20,000 lines) instead of being cut. Paged replies describe
  the page and the next offset.

### Decompiler

- **Ghidra runs in a helper process** (`elftrace-decomp`, shipped as
  `libelftrace_decomp.so`). A crash or hang in the decompiler costs one call:
  the helper is killed (120 s per function, or at once on cancel), the call
  falls back to the in-house decompiler, and the next call starts a fresh
  helper and reloads the image. Without the helper file the decompiler is
  loaded in-process as before (`ELFTRACE_DECOMP_INPROCESS=1` forces that).
  The APK now extracts native libraries at install
  (`useLegacyPackaging = true`), because only an extracted file can be
  executed.

### Analysis

- **Bundled signature libraries.** libc++ / libc++abi / libunwind from NDK
  r26, r27 and r29 (arm64), about 2,500 functions each, are shipped as
  assets. `identify_functions signatures="libcxx-ndk"` merges all three.
  `list_signatures` lists them, plus any `*.sig.json` in `<home>/signatures`.
  Rebuild with `tools/build_signature_libs.sh`.
- **`identify_functions` works on stripped images.** It only looked at
  symbols already named `sub_*`, so a stripped library offered nothing to
  match. It now also takes the functions the discovery pass finds. A name
  whose prologue matches more than one address is left out. Measured on a
  stripped NDK r27 library: 78 of 597 functions named, all 78 correct.

### Plugins

- **User plugins** in `<home>/plugins/*.json` are listed and run next to the
  bundled ones, over MCP and in the app's Plugins tab. The same `id` replaces the bundled plugin, which
  `list_plugins` marks `overridden`. Each row has a `source`.
- **New script functions**: `read_u8`, `read_bytes` (≤ 4096 bytes),
  `function_at`, `callers`, and `emulate` (200,000 instructions / 2 s per
  call, 16 calls per script). Scripts stop when the request is cancelled.
- `docs/PLUGINS.md` documents the manifest format and the whole script API.

### CI

- **On-device job** (`device-test`): installs the APK on an x86_64 API 30
  emulator (arm64 runs through ARM translation) and runs
  `tools/device_smoke.py` against the app's MCP server.
  `tools/ci_device_smoke.sh` does the same on a rooted phone.
- The build checks that the helper is packaged.

## 3.0.0

Fixes for the defects found while reverse engineering and testing 2.0.0 on a
device, plus the design changes those fixes needed. The 2.0.0-fixed build
applied most of these as byte patches and smali hooks; here they are made in
the source.

### Security

- **The MCP server listens on loopback unless the token is on.** 2.0.0 always
  bound `0.0.0.0` with the token off by default, so anyone on the same Wi-Fi
  could read and write the home folder and patch files. Clients on the phone
  and computers using `adb forward` are unaffected. Turning the token on (Settings)
  opens the server to the LAN, as before. The dialog shows which mode is active
  and only shows the LAN address when it is reachable.
- **Every path a tool reads is confined to the home folder.**
  `identify_functions signatures=`, `run_plugin plugin=` (a manifest file)
  and `list_plugins dir=` read the argument as given: from any directory the
  app can read, and relative to the process working directory (`/`) rather
  than the home folder.
- **Patches are refused in data tables.** The shared "is this address
  executable" check accepted any section whose *name* contained `text`,
  `plt`, `init` or `fini`, so `.got.plt`, `.rela.plt`, `.init_array` and
  `.fini_array` counted as code. It now uses the section's `SHF_EXECINSTR`
  flag. The same check gates decompile, flowchart, plugin patches and Rhai
  `is_executable`.

### Fixes

- **The service sets up the decompiler and plugins itself** (`NativeBackend`).
  Before, only MainActivity did. A server started from the service (boot,
  `am start-foreground-service`, sticky restart) without the activity
  decompiled with the in-house fallback instead of Ghidra. In that case
  `list_plugins` / `run_plugin <id>` also failed with "no plugins directory
  found".
- **Bundled plugins are available to the MCP server**: they are unpacked into
  app storage and registered over JNI (`setPluginsDir0`).
  `ELFTRACE_PLUGINS_DIR` still overrides them.
- **`apk_batch` accepts the home folder itself** (`"."` or its path), not
  just its subfolders.
- **Reproducible plugin output.** The symbol table was a `HashMap`, so Rhai
  `find_symbols`, symbol rules, discovery and the Ghidra symbol feed iterated
  in a different order in every process. With the per-rule match cap, even the
  *set* of matches could change. It is now a `BTreeMap` in address order.
  2.0.0-fixed achieved this by zeroing std's hash keys. The source fix keeps
  HashDoS randomisation everywhere else.
- **Large replies are no longer cut into invalid JSON.** The 400,000-byte
  reply cap is now 16 MiB (the HTTP body limit). A reply that still exceeds it
  is marked `isError`.
- `serverInfo.version` reports the engine version (it said 1.0.0 in 2.0.0).

### Design

- **The MCP server handles requests in parallel.** 2.0.0 held one lock around
  the whole host for every call, so a single long `hbc_decompile` (minutes on
  a large function) blocked every client and every tool. Each cached ELF or
  Hermes bundle now has its own lock: requests on other files, `initialize`,
  `tools/list` and `ping` are answered while it runs. A request on the busy
  file waits up to 30 s, then gets an error naming the tool that holds the
  file and how long it has been running, instead of hanging.
- Opening a file no longer holds the cache lock while the file is parsed.

### Tests

- `elftrace-core/tests/v3_regression_tests.rs`: one test per fix above
  (executable check on `.got.plt`/`.rela.plt`/`.init_array`/`.fini_array`,
  `patch` refused in the GOT, symbol order, a busy file not blocking other
  requests, the home folder itself, confined side paths, the registered
  plugins directory).
