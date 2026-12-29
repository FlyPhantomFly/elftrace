# How ELFTrace works

You can use ELFTrace without reading this page. It helps when you want to know
why something behaves the way it does, or how far to trust a result.

## The problem it solves

Programmers write *source code*. A compiler turns it into *machine code*, the
numbers a processor actually executes. On the way, comments, most names and much
of the structure are thrown away. When all you have is the compiled file, you
have to work backwards. ELFTrace is a set of tools for doing that.

## The parts

```mermaid
flowchart LR
    you([You]) --> app[Android app]
    ai([AI assistant]) --> mcp[MCP server]
    app --> engine[Analysis engine]
    mcp --> engine
    engine --> ghidra[Ghidra decompiler<br>separate process]
    engine --> other[Disassembler, assembler,<br>emulator, Hermes, APK and DEX readers]
```

**The app** is what you see and touch. It is written in Kotlin.

**The engine** does the analysis. It is written in Rust and is shared by the
app, the MCP server and the desktop program.

**The decompiler** is the one from [Ghidra](https://ghidra-sre.org/), an open
source tool from the US National Security Agency. It runs in a separate process.
If it crashes or hangs on an unusual function, you lose that one result and the
app carries on. If Ghidra cannot be used, ELFTrace falls back to a simpler
decompiler of its own.

**Other libraries** do specific jobs: [Capstone](https://www.capstone-engine.org/)
turns machine code into readable instructions,
[Unicorn](https://www.unicorn-engine.org/) emulates a processor, and
[hermes-decomp](https://github.com/FlyPhantomFly/hermes-decomp) reads React Native
bundles.

**The MCP server** lets an AI assistant call the engine. MCP (Model Context
Protocol) is a common standard for giving assistants tools. The server is off
until you turn it on.

## What happens when you open a file

1. ELFTrace copies it into the app's private storage.
2. It reads the file's tables: its sections, the list of names, and which other
   libraries it needs.
3. It waits for you. Code is disassembled or decompiled when you ask for it.

Nothing in the file is executed. Opening a hostile file does not run it.

## Static analysis and emulation

Most of ELFTrace is **static analysis**: studying the file without running it.

The **emulator** is the exception. It runs one function on a simulated processor
with simulated memory. Common system functions, such as copying memory or
comparing strings, are imitated. There is no network, no file system and no
other program in there, so the code cannot reach anything on your phone.

The limit is that an emulator is not a real device. A function that expects
files, the network or a fully started app may stop early or return something
different from what it would on a phone. The result lists what had to be assumed.

## How much to trust what you see

| What you see | How reliable it is |
|---|---|
| Disassembly | Very close to the truth. These are the real instructions. |
| Names from the file | Reliable. The file contains them. |
| Decompiled code | A careful reconstruction. Types, variable names and sometimes the structure are guesses. |
| Cross-references | What could be found by reading the code. Calls worked out at run time can be missed. |
| Recognized library names | A match against known code. Good evidence, not proof. |
| Protection and plugin findings | Leads to check by hand, not verdicts. |

When something matters, check it against the disassembly or run it in the
emulator.

## Where your work is kept

- **Names, notes, bookmarks and patches** for a library are stored inside the app
  and tied to the contents of the file. A renamed copy of the same file gets them
  back; a newer version of the library starts clean. Edits to a Hermes bundle are
  kept the same way.
- **Patched files** are written only when you export, save or rebuild. They are
  new files. The original file is never overwritten. An installed app is replaced
  only if you choose to [rebuild and install it](PATCHING_AND_EMULATION.md#putting-a-change-back-into-an-app).
- **Android's backup**, if you have it on, covers your names, notes, bookmarks,
  patches and own plugins. Pinned files and the names from an Il2Cpp JSON are too
  large for a cloud backup, so open those files again after restoring.

## Privacy and the network

ELFTrace does its analysis on the device and does not upload your files.

The MCP server, which you start yourself, is the network feature that stays on.
Be aware of what it connects: whatever an AI assistant reads through it is sent
to that assistant's provider as part of the conversation. See
[AI clients](AI_CLIENTS.md#stay-safe). The **Updates** tab of the Settings
dialog contacts GitHub Releases when you tap **Check for updates** or
**Download and install**, and in the background only if you turned on update
notifications. It sends no file data and nothing about the library you have
open.
