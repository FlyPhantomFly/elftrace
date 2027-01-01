# APK and DEX

An **APK** is the file that installs an Android app. It is a zip archive holding
the app's code, its resources and a signature. The Java and Kotlin code is
compiled into **DEX** files, and any native code into `.so` libraries.

## Open a package

Use **Open** for a file, or **Apps** for something already installed. If the
package contains libraries or bundles, ELFTrace offers them in a list. Pick one
to analyze it, or tap **Open Package**.

The package also stays available as a bar at the top of the Files screen while
you study one of its libraries. Tap it to go back to the package.

The package screen has six tabs: **About**, **Classes**, **Strings**, **Uses**,
**Components** and **Resources**.

## About

The first tab summarizes the app.

**Signature.** Says whether the package's signature checks out, and shows the
fingerprint of the certificate. "Signature verified" means the contents match
what that certificate signed. It does not tell you who owns the certificate.
To know that, compare the fingerprint with a copy you trust. The scheme chips
name every signing block it carries, including v3.1 and the v3.2 hybrid block
that pairs a classical key with an ML-DSA key; the certificate shown is the
classical one from the newest block.

**Basics.** Package name, version, the Android versions it supports and the
screen that opens first.

**Built with.** Packers, protections and frameworks that ELFTrace recognizes from
the names of files in the package. A *packer* hides or encrypts an app's code.
Treat these as hints.

**Manifest.** The *manifest* is the app's description of itself. This section
points out things worth a look, such as parts of the app that other apps can
start. These are leads, not proof of a security problem.

**Archive oddities.** Unusual zip structure that a normal build does not produce
and that is sometimes used to confuse analysis tools.

## Classes

Browse the app's Java and Kotlin classes. Tap a class to see its fields and
methods, and tap a method to read its **bytecode**: the instructions of
Android's virtual machine. ELFTrace shows bytecode; it does not turn it back into
Java.

Many apps shorten their names before release, so you may see classes called `a`
or `b`.

A method marked **native** has no bytecode. Tap it to jump to the function in a
`.so` library that implements it.

### Change a method

Tap **Change** under a method's facts to change what it does:

- **Return**: the method returns at once, with a value you pick: `true` or
  `false`, a number, a text for a method that returns a string, or `null` for a
  method that returns an object. A `void` method simply does nothing. A
  constructor (`<init>`) cannot do this.
- **Constant**: pick one of the numbers or texts the method loads and type a new
  one. A number can be any value of that register size: the app widens the
  instruction when it has to. A text can be any text; a new one is added to the
  DEX. Both rewrite the DEX with DexFile.
- **Condition**: pick an `if` and turn it round, so the code goes the other way.
- **Body**: replace the whole method body with smali, either the instructions
  with their `.registers` or `.locals` line, or a full `.method` block.
- **Call**: insert a call to a static method with no arguments and a `void`
  result, at the start of the method or before every return. A constructor
  cannot get this call.

Tap **Add** to add smali to the class or DEX: a method, a field or a whole new
class. When a table of 65,536 entries is full, ELFTrace splits the classes into
another `classesN.dex` in the app copy.

ELFTrace shows the instructions (or members) before and after; tap **Keep** to
keep the change. Kept changes are listed in a bar above the package's pages,
where you can remove one or tap **Rebuild App** to put them all into a copy of
the app
(see [Putting a change back into an app](PATCHING_AND_EMULATION.md#putting-a-change-back-into-an-app)).
The package screen's menu also offers **Rebuild App** without code changes, with
switches for debuggable, cleartext traffic, exported components and trusting
user certificates.

ELFTrace remembers your changes. Close the app or open another package, and they
are there again when you come back. The app you changed is listed in **Recent
files**, where you can also export the changes with **Export notes** or clear
them. An installed app opens from that list; for one that is not installed, open
its APK again.

Changes belong to one version of the app's code. After an update they are kept
but not used, and the package screen says so: a change made to one version could
do something else in the next.

An AI assistant can make the same changes with
[`dex_patch`](MCP_TOOLS.md#java-and-kotlin-code) and write them into a copy of the
app. Its changes are its own and do not appear in your list. It cannot sign the
copy. To install it, open the file from the `ELFTrace` folder, choose **Rebuild
App** in the menu and tap **Rebuild**.

In the app, DexFile writes the changed DEX again, keeping the other classes,
attributes and debug information. On the desktop server, which has no Java VM,
only in-place edits work: return, a constant that fits its instruction and one
of the strings already in the DEX, and a turned condition. The new ops are
refused there with a message saying they need the app.

Writing the DEX moves code inside the file, but the rest of the app keeps
working: references are by name and index in the rewritten tables. Code that an
early return skips stays in the file but never runs.

## Strings and Uses

**Strings** lists the text constants in the code. Tap one to find where it is
used.

**Uses** answers "where is this used?" for a method, field, class or string. Part
of a name is enough. For example, `Cipher->getInstance` finds code that sets up
encryption.

## Components

An app is made of *components*: **activities** (screens), **services**
(background work), **receivers** (they listen for events) and **providers** (they
share data). This tab lists them.

**Reachable** narrows the list to those other apps can use, which is where to
start when you check an app's security. Tap one to see any permission it asks
for, the links it answers, and **Open the class** to read its code.

## Resources

*Resources* are the named values and files packed with the app, such as its text,
colors and images. Filter by name, or by a number such as `0x7f010000` if you
found one in the code.

## Native links

**Native Links**, a button under the libraries on the **About** tab, matches
every `native` method in the Java code to the library function behind it. It is
the quickest way from the Java side of an app to its native side. Methods with no
implementation are marked.

## Limits

- Packages with more than 512 MB of unpacked DEX are refused.
- Bytecode can be changed only in the three ways above: a new string that the
  app does not already contain, or a number too large for its instruction, needs
  code to move, which ELFTrace does not do.
