# Sample files

Small files made for the guides. Download one to your phone and open it in
ELFTrace. All of them are built from the source beside them; none contains
anyone else's code.

| File | What it is | Used in |
|---|---|---|
| [`libvault.so`](libvault.so) | A 64-bit ARM library that hides a few things, built from [`vault.c`](vault.c) | [Advanced walkthrough](../ADVANCED_WALKTHROUGH.md), [How an ELF library is put together](../ELF_FILES.md) |
| [`shop.hbc`](shop.hbc) | A Hermes bundle (bytecode 96), compiled from [`shop.js`](shop.js) | [How Hermes bytecode works](../HERMES_BYTECODE.md) |

The command that builds each one is at the top of its source file.
[Your first exercise](../FIRST_EXERCISE.md) has you write and build a library of
your own.
