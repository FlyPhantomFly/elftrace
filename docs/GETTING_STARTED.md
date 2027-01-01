# Getting started

This page takes you from installing ELFTrace to reading your first function.

## What you need

- An Android phone or tablet with a 64-bit ARM processor (arm64-v8a). Almost
  every phone from the last several years has one.
- Android 7.0 or newer.

You do not need root.

No phone? The [desktop server](DESKTOP.md) runs the same engine on Linux and
macOS. It has no screens of its own, so you use it through an AI client.

## Install

1. Download `ELFTrace_<version>.apk` from the
   [releases page](https://github.com/FlyPhantomFly/elftrace/releases).
2. Open the downloaded file on your phone.
3. If Android asks, allow your browser or file manager to install apps, then
   tap **Install**.

To check the download, compare its SHA-256 checksum with the one in the
release's `SHA256SUMS` file.

## Open a file

There are three ways to get a file into ELFTrace.

**From storage.** On the **Files** screen, tap **Open** and pick a file.

**From an installed app.** Tap **Apps** and choose an app. The list has a filter
box and two tabs, **Installed** and **System**. ELFTrace then shows the native
libraries and React Native bundles inside the app you picked.

**From another app.** Share a file to ELFTrace, or choose ELFTrace under "Open
with", from a file manager or chat app.

ELFTrace understands:

| File | What it is |
|---|---|
| `.so` and other ELF files | Compiled native code |
| `.apk` | An Android app package |
| `.apks`, `.xapk`, `.apkm` | An app split into several APKs and bundled together |
| `.hbc`, `index.android.bundle` | Compiled JavaScript from a React Native app |

When you open a package, ELFTrace asks which library or bundle inside it you
want. Choose one, or tap **Open Package** to look at the package itself.

ELFTrace always works on its own copy of a file. Your original is never
changed. The one way to change an installed app is
[Rebuild App](PATCHING_AND_EMULATION.md#putting-a-change-back-into-an-app), and
Android asks you before it does anything.

## Find your way around

With nothing open, the Files screen offers three ways to start: an installed app,
a file, or the [MCP server](AI_CLIENTS.md) for AI clients. After you open a
library, a row above the function list suggests what to look at next; the cross
hides it.

There are four screens, listed along the bottom of the window. On a tablet or
other wide window they run down the left side.

| Screen | What you do there |
|---|---|
| **Files** | Open files and browse the list of functions |
| **Code** | Read one function: **Disasm**, **Decompile**, **Flowchart** and **Hex** |
| **Analysis** | See every tool for the open file (**Tools**), search its text (**Strings**), run functions (**Emulate**), check a library (**Security**) and search all its code (**Search**) |
| **Plugins** | Run ready-made searches, such as looking for root detection |

The **Help** button (the question mark on the Files screen) opens this guide
for the version you have installed: the page about the library, package or
bundle that is open, or the contents when nothing is. Versions up to 4.7.0 do
not have it.

The **Settings** button (the gear beside it) opens a dialog with
three tabs. **General** switches between day and night colors and opens
**Appearance** and the MCP server. **Updates** checks GitHub Releases for a newer
version when asked, and under **Links** has the changelog, the releases page and
the [Reverse Engineering Discussion](https://t.me/+WeB9czfzI54zNWY5)
group on Telegram. **About** shows the app version, links to the documentation
and changelog for that version, and lists the licenses.

While something runs, such as an export, a line above the navigation says so. Tap
it to see how far it is, to go to it or to cancel it. Messages appear at the
bottom of the screen. After a file is saved, the message can open or share it;
after a patch, it can undo it. A message about an error stays until you close it.

**Appearance** sets the theme (dark, light, AMOLED black, the night-blue
**Phantom**, or the same as the phone), the app's logo, an accent color (a preset, your own, or one taken from a picture), a
tint for the page, the text size, the row density (comfortable targets, or
compact rows like 4.3.0), the font of the code (you can import a font file; the
Hex view stays monospace so its columns line up) and the language.
With Hindi or Russian chosen, buttons, tabs, menus, headings and field names
are translated. Explanations, messages and technical names stay in English.
ELFTrace starts dark, with a green accent and a blue tint. AMOLED and Phantom
have no tint until you choose one, and Phantom has its own accent.

### Keeping ELFTrace up to date

On the **Updates** tab, **Check for updates** asks GitHub whether a newer
version is out. ELFTrace contacts GitHub only when you tap it, unless you turn
on **Notify me about new versions**: then it checks by itself and posts a
notification once when a new version appears. With **Daily** it looks about
every 6 hours, so you hear of a release the same day; with **Weekly**, once a
week. Android picks the moment and can put a check off to save battery,
especially for an app you rarely open. The same tab shows when the last check
ran. On Android 13 and later, ELFTrace asks for permission to show
notifications when you turn the switch on.

When a newer version is found, **Download and install** fetches it from GitHub
and checks it before anything is installed:

- the file's SHA-256 checksum must match the one published with the release
  (`SHA256SUMS`), so a broken or altered download is thrown away;
- it must be ELFTrace, newer than what you have, and signed with the same key.
  Android itself refuses an update signed with another key; checking first
  gives a clear message instead.

Android then shows its own install question. The first time, it may ask you to
allow ELFTrace to install apps: the tab opens that switch for you, and you tap
**Install** again when you come back. ELFTrace closes while it updates. Your
files, names and notes stay as they are.

## Read your first function

1. Open any `.so` file. If you don't have one handy, tap **Apps**, pick an app
   and choose one of its libraries.
2. On the **Files** screen you now see a list of names with addresses. These are
   the file's *symbols*, mostly functions. Tap the **Functions** filter.
3. Tap a name. The **Code** screen opens on **Disasm**, which shows the
   processor instructions.
4. Tap **Decompile**. ELFTrace rewrites the instructions as something close to C,
   which is much easier to read.

Do not worry if the list shows names like `sub_1a2b40`, or very few names at
all. Many libraries are *stripped*, meaning the names were removed before
release. [Native libraries](NATIVE_LIBRARIES.md#when-names-are-missing) shows how
to get some of them back.

## Coming back later

When no file is open, the Files screen lists what you used lately under
**Recent**. **Go on where you were** opens the last file at the function and tab
you left it at. Your function names (those from an Il2Cpp JSON too), notes, bookmarks
and patches for a library are kept and return when you open it again, and so are
your edits to a Hermes bundle.
Tap **Manage** (or choose **Recent Files** from the menu on the file card) to pin,
rename or remove entries, export and import your notes, and free the space used
by cached copies.

When an app updates, its libraries change and a new version of a library starts
without your names. If an earlier version with the same file name has names or
bookmarks, ELFTrace offers to **carry them over**: it compares the two builds
function by function and lists each match with how sure it is (**Sure** for the
same name or the same bytes, **Likely** or **Unsure** with a similarity score).
Tick the ones you want and tap **Carry over**. Unsure matches start unticked.
Patches stay behind, because the bytes they change differ between versions. You
can also start it yourself: open the new version, then in Recent Files choose
**Carry over to the open library** on the old one.

## Choose a logo

Under **Appearance**, **Logo** has twelve icons for the home screen: E Phantom
(the first one), Night Shell, Caped, Hex Phantom, Hood, Night Flight, Trace
Phantom, Prompt Phantom, Moon, Outline, Amber, and Classic, the icon of earlier
versions. When you choose another, some home screens drop the shortcut you
placed. Put it back from the list of apps.

## Keyboard shortcuts

With a physical keyboard:

| Keys | Action |
|---|---|
| Ctrl+1 to Ctrl+4 | Files, Code, Analysis, Plugins |
| Ctrl+O | Open a file |
| Ctrl+F | Search the list or the code |
| Ctrl+G | Go to an address |
| Ctrl+C | Copy the selected rows, or all the code |
| Ctrl+E | Assemble over the one instruction you picked with **Select** |
| Ctrl+D | Bookmark the function |
| Alt+Left | Back to the previous function |

Meta+/ shows the list on screen.

## Next

- [Your first exercise](FIRST_EXERCISE.md): find a hidden password and change how
  a program behaves.
- [Native libraries](NATIVE_LIBRARIES.md): the full guide to reading code.
