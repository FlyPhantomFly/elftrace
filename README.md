![ELFTrace banner](docs/assets/banner.svg)

# ELFTrace

ELFTrace is an Android app and a Rust analysis engine for inspecting ELF
libraries and Hermes bytecode bundles. It provides a Compose UI on the device
and an MCP server so AI clients can disassemble, decompile, emulate, search and
patch files with the same engine.

The app is built for arm64-v8a Android devices (Android 7.0 / API 24 and
newer).

## Features

- **ELF analysis** — sections, segments, symbols, imports and exports, JNI
  links, disassembly, xrefs, call hierarchy, value tracing, strings, entropy
  and security scans, function discovery, names for libc++, OpenSSL,
  BoringSSL and Flutter engine functions in stripped files, and a build diff across two versions of a library.
- **Decompilation** — Ghidra runs in a helper process so a crash or hang only
  costs one call, with an in-process fallback when the helper is unavailable;
  the app shows elapsed time and a Cancel button while a run is in flight.
- **Emulation** — run a function under Unicorn with argument and memory
  setup against a small simulated system (syscalls, memory mapping, threads,
  time, JNI), and see what it returned, called and changed in memory. The app
  takes buffers, Java strings and objects, a call to make first, answers for
  imported functions and a log of the calls to them.
- **IDA view** — the whole library as one paged listing in address order, with
  names in the operands, strings and pointer slots between the functions, and
  the line's actions (references, assemble, rename, Frida hook) a hold away.
- **Deobfuscation** — encoded and stack-built strings, decryptors run in the
  emulator, anti-debugging instructions that can be replaced with NOPs,
  flattened control flow turned back into direct jumps, and fake branches that
  always go one way folded away.
- **Whole-library views** — a security radar, the call graph, a string heatmap,
  clone functions, and an analysis report as Markdown or HTML.
- **Hermes / HBC** — bundle info, functions, strings, HASM disassembly,
  JavaScript decompilation, string/function xrefs and calls, a diff of two
  bundles, export as JavaScript with a source map for stack traces, and
  patching with a preview, undo and saving of a bundle. Edits are kept with the
  file.
- **APK support** — APKs and split bundles (`.apks`, `.xapk`, `.apkm`): list
  and extract entries, verify the signature, inspect the manifest, components,
  resources, icon and native library links, recognize packers and frameworks,
  and scan a folder.
- **DEX bytecode** — classes and members, strings, Dalvik disassembly of a
  method, and who uses a string, method, field or type; make a method return a
  value, change any constant or string, turn a condition round, replace a body
  from Smali, insert a call, add methods, fields or classes, and split a full
  DEX into another one, with the changes kept per version of the app.
- **Package screen** — an opened APK or installed app as a document of its
  own: signature verdict and key history, packers and frameworks, archive
  oddities, and the bytecode from class to method to instruction, with a jump
  from a `native` method to the library function behind it; the components and
  who can reach them; the resources and their values. Every installed app can be
  picked from a searchable list.
- **Rebuild an app** with a patched library or bundle in place, code edits or
  manifest switches (debuggable, cleartext traffic, exported components and
  trusting user certificates, with the difference shown first), signed on the
  device, and install it.
- **Code export** — decompile one function, what it calls or a whole library
  into a C listing or a JSON project.
- **Patching and saving** — patch instructions or data in memory, undo,
  rename functions, note something on them, and save a patched ELF image. The hex view searches the whole
  library for text or bytes with wildcards. The assembler takes arm64,
  ARM, Thumb, x86 and x86-64 (on ARM also vector and floating point lines, as
  the listing prints them) and previews the change; a branch can be forced
  or inverted and a call left out with one tap.
- **Recent files** — names (those from Il2CppDumper's `script.json` too),
  bookmarks and patches are kept per file and come back when it is opened
  again; pin a file, rename it, export or clear what was
  noted in it.
- **Help** — the question mark on the start screen and the Files screen opens
  the guide page for what is on screen.
- **Two views at once** — read the disassembly beside the flowchart, the bytes or
  the decompiled code; back and forward through everything you opened.
- **Tablets and keyboards** — on a wide window the code stays beside the lists;
  Ctrl shortcuts for search, go to address, copy and assemble (Meta+/ lists
  them); pick several rows to copy, bookmark or NOP.
- **Open from other apps** — a shared `.so`, `.apk` or `.hbc` from a file
  manager or chat app opens straight in ELFTrace; the open cached copy can
  also be shared back through the app's `FileProvider`.
- **Appearance** — dark, light, AMOLED, Phantom or the system's theme, twelve
  logos for the home screen, accent and page colors, text size, the code font
  (or your own file), and Hindi or Russian for buttons, tabs, menus and headings.
- **Settings** — a tabbed dialog with the theme, appearance and MCP server;
  an Updates tab that checks GitHub Releases on request or, if turned on, in
  the background with a notification, and installs a newer release after
  checking its SHA-256 and signer, with a link to the Telegram group; and an
  About tab with
  the version, license list, documentation and changelog for the installed
  release, plus links to the source code and issue tracker.
- **Plugins** — bundled and user plugins: declarative symbol/string/byte
  rules plus Rhai scripts, shared through the clipboard. See
  [docs/PLUGINS.md](docs/PLUGINS.md).
- **MCP server** — 86 tools over the Streamable HTTP endpoint `/mcp`
  (default `http://127.0.0.1:8765/mcp`), with per-client sessions
  (`Mcp-Session-Id`, or a `workspace` handle under the session-less protocol
  revision 2026-07-28), cancellation, progress notifications, paged replies and
  output schemas for every JSON reply; resources (open file, unsaved patches,
  plugins) and prompts for common jobs such as triaging an app; a token stored
  encrypted and a read-only mode. The same engine ships as a standalone `elftrace-mcp` binary for desktop clients
  (stdio or `--http`).

## Install

Download the latest APK from this repository's Releases page (arm64-v8a
only), or build it from source below.

## Build

Prerequisites: JDK 21, the Android SDK, an Android NDK (CI uses r30; the
development setup uses r29), Rust stable (CI pins 1.95.0) with the
`aarch64-linux-android` target, and cargo-ndk 3.5.4.

```sh
tools/build_engine.sh        # builds libelftrace.so and the Ghidra helper into app/src/main/jniLibs
./gradlew testDebugUnitTest assembleRelease
python3 tools/check_native_alignment.py app/build/outputs/apk/release/app-release.apk
```

The APK is written to `app/build/outputs/apk/release/app-release.apk`.
`app/src/main/jniLibs/arm64-v8a/libnative_rt.so` (the Ghidra backend) is
committed prebuilt; the other native libraries are generated and ignored.

Host tests:

```sh
tools/host_test.sh
cd elftrace-core && cargo fmt --check
```

More detail is in [docs/TESTING.md](docs/TESTING.md).

## Connect an MCP client

1. In the app, open the MCP server dialog and start the server (it runs as a
   foreground service).
2. Forward the port from a computer:

   ```sh
   adb forward tcp:8765 tcp:8765
   ```

3. Point the client at `http://127.0.0.1:8765/mcp`.

The server asks for a token, `Authorization: Bearer <token>`, which the dialog
shows with a copy button. It listens on the phone itself only, until "Allow
other devices" in its settings opens it to the network. "Require token" can be
turned off for a client that cannot send one; then any app on the phone that
has network access can use the server while it runs. On the phone every path a tool reads or writes is
confined to the ELFTrace home folder (`/storage/emulated/0/ELFTrace`), apart
from the file the user has open in the app; a desktop build with no home
folder has no such restriction.

Without a phone, use the desktop server: releases have `elftrace-mcp` for Linux
(x86-64, arm64) and macOS (Apple silicon), with the decompiler, plugins and
signature libraries. [Desktop](docs/DESKTOP.md) says how to connect a client.

## Documentation

New to ELFTrace? Start with the [user guide](docs/README.md).

- [Getting started](docs/GETTING_STARTED.md)
- [Advanced walkthrough](docs/ADVANCED_WALKTHROUGH.md)
- [How it works](docs/HOW_IT_WORKS.md)
- [MCP tool reference](docs/MCP_TOOLS.md)
- [Desktop server](docs/DESKTOP.md)
- [Building and testing](docs/TESTING.md)
- [Writing plugins](docs/PLUGINS.md)
- [Changelog](CHANGELOG.md)
- [Roadmap](ROADMAP.md)

## Community

<p align="center">
  <a href="https://t.me/+WeB9czfzI54zNWY5">
    <img src="https://img.shields.io/badge/Telegram-Reverse%20Engineering%20Discussion-2CA5E0?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram: Reverse Engineering Discussion" />
  </a><br />
  <a href="https://t.me/Fly_Phantom_Fly">
    <img src="https://img.shields.io/badge/Telegram-%40Fly__Phantom__Fly-26A5E4?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram: @Fly_Phantom_Fly" />
  </a>
</p>

## License

The source is MIT, see [LICENSE](LICENSE). The app and the desktop server also
contain components under their own licenses, among them Unicorn (GPL-2.0),
Capstone and Ghidra's decompiler. The app lists them all under Licenses in the
Settings dialog's About tab, and the desktop archive in `THIRD-PARTY-LICENSES.txt`.
