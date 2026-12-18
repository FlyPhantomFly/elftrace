# Roadmap

Ideas found while reverse engineering 2.0.0 and building 3.0.0, ordered by
value for effort. Each one names the code it touches.

**Done in 3.1.0:** 1, 2, 3, 8, 10 (libc++ only), 11, 13, 18 (written, not
yet run on GitHub). **Done in 3.2.0:** 5, 7 (the fallback, plus
hermes-decomp pinned to the fork with the v99 fix). hermes-decomp stays
pinned to `FlyPhantomFly/hermes-decomp` until upstream merges
SymbioticSec/hermes-decomp#36; then pin upstream's merge commit. See
`CHANGELOG.md`. Still open from those items:
per-client sessions keyed by `Mcp-Session-Id` (2), signature libraries
beyond libc++ (10: BoringSSL, the Flutter engine and Unity need reference
builds with symbols), and cancelling an emulator run mid-way (1).
New from 3.1.0: run hermes-decomp in the helper process as well, so a
cancelled Hermes decompile stops instead of finishing in a background
thread (it cannot be interrupted in-process).

## Known limits (3.2.0)

- **Hermes cancel.** A cancelled `hbc_decompile` frees the client and the
  bundle, but hermes-decomp cannot be stopped mid-function: its `hbc-worker`
  thread keeps one core busy until the function is done (minutes for a large
  function such as #2604 in the 50,334-function test bundle).
- **Emulator cancel.** An emulator run cannot be cancelled mid-run (the
  Unicorn handle is not `Send`); runs are capped at 10 s.
- **In-process Ghidra.** Without the helper file (desktop builds,
  `ELFTRACE_DECOMP_INPROCESS=1`), a decompile notices a cancel only after it
  returns, and a crash in it still takes the process down.
- **CI device job.** `device-test` has not run on GitHub yet. It relies on the
  API 30 x86_64 emulator image running arm64 code through ARM translation.
- **Host tests.** CI installs `gcc-aarch64-linux-gnu`. Without it (as on the
  development machine), `tools/host_test.sh` provides NDK-clang shims.
- **Plugins tab.** Loading `<home>/plugins` in the app's Plugins tab is checked
  by compiling, not yet by a UI flow.

## MCP server

1. **[done 3.1.0] Cancellation and progress.** Since 3.0.0 each request runs on its own
   thread. Handling MCP `notifications/cancelled` would need a cancel flag
   checked by the long loops: hermes-decomp's per-function pass, the
   emulator's instruction budget, Ghidra calls between functions. Sending
   `notifications/progress` over the SSE stream would show which function a
   long call has reached. This would also let a client stop a long call such
   as decompiling function 2604, which currently runs for many minutes.
2. **[done 3.1.0: `close_file`] Discard a session.** Patched ELF images and
   Hermes sessions live until the process ends, and any client sees another
   client's unsaved patches. The full Hermes run hit exactly this: function
   2855 showed a string patched by an earlier run. A tool that drops one cache
   entry (`Cache::remove`) fixes it; per-client sessions keyed by
   `Mcp-Session-Id` would go further.
3. **[done 3.1.0] Paged replies instead of a byte cap.** `hbc_decompile`, `hbc_disasm`,
   `strings` and `decompile` could take `offset`/`limit` in lines, so a
   2 MB function comes back in pieces that fit a model's context.
4. **MCP resources and prompts.** Expose the open file, saved patches and
   plugin manifests as `resources/*`, and recipes such as "triage this APK"
   as `prompts/*`.
5. **[done 3.2.0] Make replies match the tool descriptions.** `hbc_info` has no `file` key,
   `hbc_functions` / `hbc_strings` return `functions` / `strings` rather than
   `items`, and `hbc_decompile` returns JavaScript. Fix the descriptions, or
   publish an `outputSchema` for each tool.
6. **Expand `~` in tool paths** the same way as in the home-folder setting.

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
9. **More Ghidra architectures.** Sleigh specs for ARM32 and x86/x86-64
   already ship in `assets/sleigh`; check that the Ghidra path is used for
   them, not only for AArch64.
10. **[libc++ done 3.1.0] Signature libraries.** `build_signatures` / `identify_functions` exist but
    no library ships with the app. Bundle signatures for common Android
    libraries (libc++, OpenSSL/BoringSSL, Flutter engine, Unity), so stripped
    binaries come back with names.
11. **[done 3.1.0] Rhai host API.** Scripts already get 18 functions; `read_u8` /
    `read_bytes`, `caller` and `emulate_function` exist as names but are not
    registered. Adding them makes plugins such as decryptor emulation possible.
12. **Diff two builds.** `compare_functions`-style diffing between two versions
    of a library (match by signatures, then report changed bodies). This is
    what the reverse-engineering phase did by hand between 1.0.0 and 2.0.0.

## App

13. **[done 3.1.0] User plugins in the home folder.** Load `<home>/plugins/*.json` next to the
    bundled ones, so a user or an agent can add rules without rebuilding.
14. **Server status in the UI.** Show running requests, the busy file and
    elapsed time. 3.1.0 added the `server_status` tool with exactly this
    data; the UI still has to show it.
15. **Deprecated Compose API.** `BasicTextField(value, onValueChange)` in
    `DecompileScreen.kt` (build warning). Migrate to `TextFieldState`.

## Build and CI

16. **Fix `try_compile` in `accuracy_tests.rs`.** It does not stop after the
    first compiler that succeeds, so it always also needs
    `clang --target=aarch64-linux-gnu` with glibc headers.
17. **Reproducible engine builds.** Record the Rust, NDK and cargo-ndk
    versions in the APK, for example in `serverInfo` or an asset. 2.0.0 had
    to be dated from its notes section.
18. **[written 3.1.0, not run yet] On-device test job.** The device batteries
    and UI flows used during development could run as an instrumented CI job
    on an emulator, so regressions like 2.0.0's service-start bug show up
    before release.
