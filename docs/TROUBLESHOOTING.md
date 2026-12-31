# Troubleshooting

## Installing and opening files

**The app will not install.**
ELFTrace needs a 64-bit ARM device (arm64-v8a) with Android 7.0 or newer. If an
older copy signed by someone else is installed, such as one you built yourself,
uninstall it first. Uninstalling deletes your notes, so export them before you do
(**Manage** under Recent, then **Export notes**). After installing again, tap
**Import notes** at the top of the same list and pick the file: ELFTrace shows
what it would add or change, then merges it. The notes appear when you open the
library again. The export does not contain the names from an Il2Cpp JSON; keep
the `script.json` and load it again.

**A file will not open.**
ELFTrace reads ELF libraries, APK packages and Hermes bundles. A `.dex` file on
its own cannot be opened in the app; open the APK it came from.

**An app is missing from the Apps list.**
Look on the **System** tab too, and try searching by package name. ELFTrace does
not list itself.

**"The copy of that file is gone."**
The cached copy of a recent file was removed to free space. Open the file again
from where it is. Your names, bookmarks and patches are still there.

## Reading code

**There are hardly any function names.**
The library is stripped. See
[When names are missing](NATIVE_LIBRARIES.md#when-names-are-missing).

**A function has no callers, but something must call it.**
It may be called through a pointer that is worked out while the program runs,
which reading the code cannot always find. See
[Cross-references](NATIVE_LIBRARIES.md#cross-references).

**Decompiling is slow or gives an odd result.**
Very large or obfuscated functions are hard. You can cancel. Compare with the
disassembly when the result looks wrong.

**The code is nonsense.**
You may be looking at data rather than code, or at a packed library whose real
code is decrypted only while it runs. **Analysis**, then
[**Security**](NATIVE_LIBRARIES.md#security-checks), can give a hint of the
second.

## Running and patching

**The emulator stops early or returns something unexpected.**
Read the **Notes** in the result. The function may need files, the network or a
running app, which the emulator does not have.

**Assemble refuses my instruction.**
On ARM, write the line the way the listing prints that kind of instruction:
vector, floating point and system instructions are matched against the
disassembler, so another spelling of them is refused. A conditional Thumb
instruction cannot be typed without its `it`: replace the whole block. Raw hex
bytes work for any instruction.

Versions up to 4.7.0 have no floating point, vector or exclusive instructions
(such as `ccmp`, `adc` or `ldxr`), and take a negative step shown as
`#0xfffffffffffffff8` only as `#-8`.

**The app crashes or behaves oddly after I patched a library.**
The usual causes:

- **True** or **False** was applied in the middle of a function, over a `bti c`
  or `paciasp` at its start, or on a function only one instruction long.
- The new code was longer than what it replaced and went over the next
  instructions.
- In 32-bit code, a shorter patch went over a 4-byte instruction
  [inside an `it` block](PATCHING_AND_EMULATION.md#32-bit-code-with-it-blocks).
- A branch you removed was a safety check, such as the one before a `switch`.

**Undo**, and see [Patch a function](PATCHING_AND_EMULATION.md#patch-a-function).
Some apps also check their own files.

**My library patch has no effect.**
Check that the app on the phone is the rebuilt one. A change to a pointer that
the phone fills in while loading is
[overwritten](ELF_FILES.md#before-you-rely-on-a-patch).

**A Hermes function behaves wrongly after I edited it.**
**Undo**, then check the
[rules for editing instructions](HERMES_BYTECODE.md#rules-for-editing-instructions).
In versions up to 4.7.0 a jump may point to the wrong place, a `try` or `switch`
may be shifted, or a number or string may not have fit, all without a warning.
Newer versions move or refuse those; what they cannot check is what your
instructions mean.

**Edit HASM says "string not in table".**
HASM can only name text that is already in the bundle. Change an existing string
with **Patch String** first.

**Crash Report finds no frames in the library.**
The report was written by another build of it, or by a different library. Open
the library from the exact app version that crashed; ELFTrace says when a build ID
differs. A report without frame lines (`#00 pc …`) cannot be matched.

**Rebuild App is not in the menu.**
The open file has to come from an app or package. Open it again through **Apps**,
or pick it from inside an APK.

**The rebuilt app will not run, or cannot sign in.**
Its signature changed, and some apps and services check it. See
[Putting a change back into an app](PATCHING_AND_EMULATION.md#putting-a-change-back-into-an-app).

**My Hermes edits are gone.**
Edits belong to one exact bundle, so an updated app starts clean. An edit that
was too large to be kept is announced on the screen; export before closing.

**A plugin I deleted came back.**
It is a file in `ELFTrace/plugins`, which the app reads again each time it
starts. Delete the file. See [Writing plugins](PLUGINS.md#where-plugins-come-from).

**My plugin file does not show up.**
Files in `ELFTrace/plugins` are read when the app starts, so restart it. The app
also needs "All files access" to read them.

## MCP server

**The client gets "401".**
The token is missing or wrong. Copy it again from the MCP dialog and send it as
`Authorization: Bearer <token>`.

**The client cannot connect.**
Check that the switch in the MCP dialog is on. From a computer, run
`adb forward tcp:8765 tcp:8765` again; it is lost when the cable is unplugged or
the phone restarts.

**The assistant says a path is denied.**
On the phone it can reach only the home folder and the open file. Move the file
into `/storage/emulated/0/ELFTrace`.

**The home folder cannot be read.**
Grant "All files access" from the MCP dialog's settings.

**The server stopped by itself.**
Android limits how long this kind of background service may run. Turn it on
again.

## Still stuck?

Open an issue on [GitHub](https://github.com/FlyPhantomFly/elftrace/issues).
Say which version you use, what you did and what happened. Do not include your
access token, or files you are not allowed to share.

You can also ask in the [Reverse Engineering Discussion](https://t.me/+WeB9czfzI54zNWY5)
group on Telegram. It is linked in the app too: Settings, **Updates**, under
**Links**.
