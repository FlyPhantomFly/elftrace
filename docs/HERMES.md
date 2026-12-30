# Hermes bundles

Many Android apps are built with **React Native**, which means much of the app is
written in JavaScript. **Hermes** is the engine that runs it. To start faster,
the JavaScript is compiled in advance into *Hermes bytecode*, usually a file
called `index.android.bundle` inside the APK.

If you search an APK's Java code and find very little, look for this file.

To learn what is inside one and how to read the instructions, see
[How Hermes bytecode works](HERMES_BYTECODE.md).

## Open a bundle

Open the `.hbc` or bundle file directly, or open the APK and choose the bundle
from the list.

The Files screen lists the bundle's functions. Functions without a name are shown
by number. Tap one to read it.

The screens change to suit JavaScript. **Flowchart**, **Emulate**, **Security**,
**Search** and **Plugins** are not available for bundles.

## Read a function

| Tab | What you see |
|---|---|
| **Disasm** | The bytecode instructions |
| **Decompile** | JavaScript rebuilt from the bytecode |
| **Hex** | The raw bytes |

**Calls** shows which functions create this one and which functions it creates.

Rebuilt JavaScript is readable but not the original source. A few functions
cannot be rebuilt at all; for those you get the bytecode instead.

## Search the strings

Go to **Analysis**, then **Strings**. Tap a string to see which functions use it,
then tap one to open it. Web addresses, error messages and setting names are good
places to start.

## Change something

Open any function, then use the buttons on the **Disasm** tab.

**Patch a string.** Tap **Patch String**, find the string, type the new value and
tap **Patch String** again. Before you apply it, ELFTrace shows how many places
use it. A string marked *property name* may be shared by many unrelated objects,
so take care.

**Edit instructions.** **Edit HASM** opens the function as *HASM*, the text form
of Hermes bytecode. Change it and tap **Apply Patch**. If the text cannot be
assembled, you get an error and nothing changes. Very large functions cannot be
edited as a whole; tap a single instruction in **Disasm** instead.

## Keep and save your work

Your edits are kept, and come back when you open the same bundle again. **Undo**,
on the **Disasm** tab, takes back the last one. If an edit is too large to be
kept, the screen says so; export the bundle before you close it.

Tap **Export** to write the changed bundle to your Download folder. The new file
has `_patched` in its name.

If you opened the bundle from an app, you can also
[put it back into the app](PATCHING_AND_EMULATION.md#putting-a-change-back-into-an-app).

## Crash reports

A crash in a released React Native app reports a position such as
`index.android.bundle:1:48213`. When you export the bundle's code from the
**Decompile** tab, turn on **Source map**. Tools such as `metro-symbolicate` can
then turn that position into a line of the exported file.
