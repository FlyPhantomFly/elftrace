# Advanced walkthrough: a library that hides things

In [Your first exercise](FIRST_EXERCISE.md) the function had a name and the
secret was plain text. Real libraries are rarely that kind. In this one the
names are gone, the Java method is connected in a way that hides it, the
interesting text is scrambled, there is a debugger check, and the password is
calculated instead of stored.

The point is less which button to press than **how to read what comes back**:
what a result proves, what it only suggests, and where it can fool you. Allow
about forty-five minutes.

You should be comfortable with the first exercise. If a word is new, look in the
[glossary](GLOSSARY.md).

## Get the library

Download [`libvault.so`](examples/libvault.so) (6 KB) to your phone. On GitHub,
use the **Download raw file** button. It was written for this page, for 64-bit
ARM, and does nothing harmful.

Use this file if you can, so that your addresses match the ones here. The
[source](examples/vault.c) is next to it, with the command to build it, but a
different compiler version can move things around.

**Don't read the source yet.** At the end you will compare your conclusions with
it.

The question to answer: *the app calls a Java method that takes a name and a
code. Which code does it accept, and what does it give in return?*

## 1. Look before you dig

Open the file and look at the list.

**What you see.** Twelve symbols. Nearly all are outside functions such as
`fopen`, `fgets`, `atoi`, `strlen` and `strtoul`. Only two belong to the
library: `JNI_OnLoad`, and an entry called `unlock [Dynamic JNI]`.

**How to read it.** Outside functions can't be stripped, because Android needs
their names to connect them. That makes them the most honest thing in a stripped
library:

| It uses | So it may |
|---|---|
| `fopen`, `fgets`, `fclose` | read a text file, line by line |
| `strlen` | check the length of some text |
| `strtoul`, `atoi` | turn text into a number |

There are no network functions. Whatever this library knows about a server, it
does not contact one by itself.

`unlock [Dynamic JNI]` deserves a closer look. Java usually finds a native
method by a long name such as `Java_com_example_App_unlock`. A library can
instead hand Java a table of its methods when it loads. ELFTrace found such a
table and took the name `unlock` from it.

Now open the menu on the file card and choose **Recover Functions**. The count
goes from 12 to 22 symbols. The new ones are called `sub_` plus their address.

> **Don't stop at the first list.** Before this step the library seemed to have
> two functions of its own. The four that do the real work were not shown at all.
> They are the last four, from `sub_00000A68` on. The other six are start-up code
> added by the compiler.

## 2. Collect clues from the text

Go to **Analysis**, then **Strings**, and leave the filter on **All**. Skip the
function names at the top. What remains:

| Address | Text | What it suggests |
|---|---|---|
| `0x610` | `/proc/self/status` | A file in which Linux describes the running program |
| `0x622` | `TracerPid:` | The line of that file that says whether a debugger is attached |
| `0x62D` | `com/example/vault/Vault` | The Java class |
| `0x645` | `unlock` | The Java method |
| `0x64C` | `(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;` | What the method takes and returns |
| `0x685` | `denied` | The answer when it goes wrong |
| `0x68E` | `2/(--eON` | Nonsense, or is it? |

The long one is Java's shorthand. Inside the brackets is what goes in, after
them what comes out: two texts in, one text out. That fits our question.

Two things here are worth more than they seem.

**There is a failure message but no success message.** The success answer must be
made some other way.

**`2/(--eON` is probably not text.** ELFTrace lists any run of printable bytes,
so chance produces a few of these in every file. Most are noise. To find out, tap
it: one instruction, at `0xBAC`, uses this address. Something loads this
"nonsense" on purpose, so it is data worth remembering.

> **Check a string by tapping it, not by the filter.** In ELFTrace 3.6.2 the
> **Referenced** filter misses strings that are loaded with a single `adr`
> instruction, and lists them under **Unreferenced**. Both `2/(--eON` and the
> class name are affected. The cross-references you get by tapping are right.

## 3. Read the security findings with care

Open **Analysis**, then **Security**. It says:

- *Does not look packed*, with an entropy of 3.96 out of 8 for the whole file.
- Two anti-debugging findings: `/proc/self/status`, medium, and `TracerPid`,
  high.

**How to read it.** The low entropy is good news: the code you see is the code
that runs. It does **not** say that nothing is hidden. A few scrambled bytes are
far too little to move the number for a whole file, and we already have a
suspect.

The findings come from the two strings. They prove that the text is in the file,
not that a check exists, and still less that it does anything. *High* describes
how telling the text is, not how dangerous the library is. We need the code.

## 4. Find the way in

A library starts at `JNI_OnLoad`. Open it from the **Files** list and tap
**Decompile**. In the middle you find:

```c
iVar1 = (*vm->functions->GetEnv)(vm,&pJStack_8,JNI_VERSION_1_6);
if ((iVar1 == 0) && (iVar3 = (*pJStack_8->functions->FindClass)(pJStack_8,"com/example/vault/Vault"), iVar3 != 0)) {
  iVar1 = (*pJStack_8->functions->RegisterNatives)(pJStack_8,iVar3,0x4cd8,1);
```

In plain words: find the Java class `Vault` and register **1** native method for
it, described by the table at `0x4cd8`. This is where `unlock [Dynamic JNI]`
comes from, and the `1` tells you there are no others to look for in this table.

Now open `unlock [Dynamic JNI]` and tap **Calls**:

- **Callers (0).** Not a dead function. Java calls it, and Java is not in this
  file. For an entry point, no callers is what you should expect.
- **Callees (6).** Three are JNI functions that read and create Java text. The
  other three are ours: `sub_00000A68`, `sub_00000B3C` and `sub_00000BA4`.

## 5. Get the shape first

Still in `unlock`, tap **Decompile**. The important part, slightly shortened:

```c
xVar2 = GetStringUTFChars(param_1,param_3,0);
xVar3 = GetStringUTFChars(param_1,param_4,0);
iVar1 = sub_00000A68();
if ((iVar1 == 0) && (iVar1 = sub_00000B3C(xVar2,xVar3), iVar1 != 0)) {
  sub_00000BA4();
  xVar4 = 0x8ed0;
}
else {
  xVar4 = "denied";
}
```

On the screen, the JNI calls look like
`(**(code **)(*param_1 + 0x548 /* JNI: GetStringUTFChars */))`. That is a call
through Java's table of functions. Read the name in the comment and ignore the
rest.

You can understand this without opening another function:

1. Every native method gets two extra parameters first, so `param_3` and
   `param_4` are the two texts from Java. We expect the name and the code.
2. `sub_00000A68` takes nothing and must return **0**.
3. `sub_00000B3C` gets both texts and must return **something other than 0**.
4. Then `sub_00000BA4` runs, and the answer is whatever is at `0x8ed0`.
5. Otherwise the answer is `denied`.

Two details are easy to misread:

- **One message, two reasons.** `denied` can mean a wrong code *or* that step 2
  failed. Someone who only watches the app can't tell the two apart.
- **The decompiler says `void`**, as if nothing were returned. The original
  returns text. The last call was compiled as a jump, so the decompiler lost
  track of its result; the `WARNING` lines above it say as much. When a type
  looks odd, a warning nearby is usually the explanation.

## 6. Name things as you go

Open `sub_00000A68` and tap **Decompile**. The core is:

```c
p1 = fopen((void *)"/proc/self/status",(void *)0x68c);
...
if (iStack_c0 == 0x6950726563617254 && iStack_b8 == 0x3a64) {
  uVar1 = atoi((void *)axStack_b6);
}
...
uVar1 = (unsigned int)(uVar1 != 0);
```

It reads the status file line by line and compares each line with two large
numbers. Numbers like these are often text. This processor stores the lowest byte
first, so read the pairs of digits from right to left:

```
0x6950726563617254  ->  54 72 61 63 65 72 50 69  ->  T r a c e r P i
0x3a64              ->  64 3a                    ->  d :
```

`TracerPid:`. The compiler turned a text comparison into two number comparisons,
which are faster. So the function returns 1 if a debugger is attached, and 0 if
not.

This also explains something odd: tap `TracerPid:` in the string list and you get
no cross-references. The finding was right, but following its string would have
led nowhere. **No references does not mean unused.**

You now know what this function does, so say so. Tap its name above the code,
choose **Rename** and call it `being_traced`. Go back to `unlock`, and the line
reads `iVar1 = being_traced();`.

## 7. Work out the code

`sub_00000B3C` decides whether the code is right:

```c
iVar3 = strlen(param_2);
if (iVar3 == 8) {
  uVar4 = strtoul(param_2,0,0x10);
  uVar2 = sub_00000BE0(param_1);
  bVar1 = uVar4 == (uVar2 ^ 0x2026c0de);
}
else {
  bVar1 = false;
}
```

- The code must be exactly 8 characters long.
- `strtoul` with `0x10` reads it as a hexadecimal number.
- The name goes into `sub_00000BE0`, the result is combined with `0x2026c0de`,
  and the two numbers must be equal. In C, `^` is XOR.

So there is no stored password. **Every name has its own code.** Searching the
strings for a password would never have worked.

`sub_00000BE0` is the last piece:

```c
uVar2 = (unsigned int)*param_1;
uVar1 = 0x811c9dc5;
if (*param_1 != 0) {
  do {
    param_1 = param_1 + 1;
    uVar1 = uVar1 ^ uVar2;
    uVar2 = (unsigned int)*param_1;
    uVar1 = uVar1 * 0x1000193;
  } while (uVar2 != 0);
}
```

A loop over text that mixes each character into a number is a *hash*. To find out
which one, look up its unusual constants: `0x811c9dc5` and `0x1000193` belong to
**FNV-1a**, a well-known, simple hash. Check the order of the steps as well, not
only the numbers. The closely related FNV-1 uses the same two constants but
multiplies first. Here the XOR comes first, so it is FNV-1a.

Rename the two functions `code_matches` and `hash_name`.

**Now calculate.** You don't have to write the hash yourself; the library can do
it for you. Open `hash_name`, tap **Run**, type `ada` as the **Stack string** and
run it:

```
Returned normally
RETURN   x0 = 0x38390DBB (943263163)
```

In **TRACE** you can also see that the block at `0xC00` ran 3 times, once per
letter of `ada`. That is a quick check that the function got your text.

Do the last step with any programmer's calculator or a line of Python:

```sh
python3 -c 'print(f"{0x38390dbb ^ 0x2026c0de:08x}")'
```

The code for `ada` should be **`181fcd65`**.

## 8. Uncover the hidden text

`sub_00000BA4` is what runs when the code is right:

```c
iVar1 = 0;
do {
  *(unsigned char *)(iVar1 + 0x8ed0) = *(unsigned char *)(iVar1 + 0x68e) ^ (char)iVar1 + 0x5aU;
  iVar1 = iVar1 + 1;
} while (iVar1 != 0x20);
```

There is our nonsense string: `0x68e` is the address of `2/(--eON`. The loop
takes `0x20` (32) bytes from there, XORs each with a number that starts at `0x5a`
and grows by one each time, and writes the result to `0x8ed0`, the very address
`unlock` returns.

You could decode it by hand. It is quicker, and less open to mistakes, to let the
function do it. Tap **Run**, leave every field empty and run it:

| Line | Value | Meaning |
|---|---|---|
| **Return** | `0x00000000` | Nothing. The function returns no value. |
| **Strings** | `"https://vault.example/api/unlock"` | Text the run produced |
| **Memory Changes** | `0x00008ED0`, was zeros | Where it was written |
| **Trace** | `0x00000BB8` ×31 | The loop repeating |

If you had looked only at **Return**, you would have thought that nothing
happened. Many functions deliver their result by writing it somewhere.

Rename the function `open_endpoint`. The success answer is a web address, stored
scrambled so that a search for `http` finds nothing.

## 9. Beware of the easy answer

Run `being_traced` in the emulator. It returns 0. Run it as often as you like; it
always returns 0. Is the debugger check fake?

No. Look at the **Imports** and **Notes** lines: the function called `fopen`
once, and the open failed because the emulator has no files. The code then takes
its "could not read the file" exit, which also returns 0. The part that compares
`TracerPid:` never ran, and you can confirm that in the trace.

So the run tells you about the emulator, not about the function. **Before you
trust a result, check that the code you care about was reached.** The decompiled
code is the better evidence here.

It has a practical side too: in the emulator this check always passes, so it
won't stand in the way of the next step.

## 10. Prove it

So far `181fcd65` is a prediction, put together from three separate functions. To
test it, run `unlock` as a whole, with a right and a wrong code.

This step needs the [MCP server](AI_CLIENTS.md), either the one in the app or the
[desktop one](DESKTOP.md). In ELFTrace 3.6.2 the **Run** button can't do it.
`unlock` was registered through a table, so nothing in its name marks it as a
Java method, and the app does not hand it the Java environment it expects. It
stops with *Stopped reading unmapped memory at 0x0*. Through the server you can
say what it is.

Ask your assistant:

> In the open library, emulate the function at 0x990 as a JNI method: set jni to
> "env", string argument 2 to "ada" and string argument 3 to "181fcd65". Then
> repeat it with the code "00000000", and with the name "bob" and the first code.
> Show me return_jstring for each.

These are the arguments it should send to `emulate_function`:

```json
{
  "address": "0x990",
  "jni": "env",
  "string_args": [
    {"index": 2, "value": "ada"},
    {"index": 3, "value": "181fcd65"}
  ]
}
```

Counting starts at 0, and 0 and 1 are the two extra parameters from step 5, so
the name is number 2.

| Name | Code | Answer |
|---|---|---|
| `ada` | `181fcd65` | `https://vault.example/api/unlock` |
| `ada` | `00000000` | `denied` |
| `bob` | `181fcd65` | `denied` |

The first line shows that the prediction was right. The other two matter just as
much. Without them, a function that accepts everything would have looked like
success. The third confirms that the code belongs to the name.

## 11. Write down what you know

A good report separates what you proved from what you concluded, and says what you
did not check.

| Finding | Evidence | How sure |
|---|---|---|
| `Vault.unlock(name, code)` is the only method registered in the table | `RegisterNatives` at `JNI_OnLoad`, count 1 | Certain for this table |
| The code is FNV-1a of the name, XOR `0x2026c0de`, as 8 hex digits | `0xB3C`, `0xBE0`; confirmed by running it | Certain |
| Success returns `https://vault.example/api/unlock` | `0xBA4`; the text came out of the emulator | Certain |
| It refuses to work while a debugger is attached | `0xA68`, read but never run past `fopen` | Very likely; not seen on a device |
| The app then connects to that address | None in this file | **Unknown.** The answer is in the app's Java code |

The last line is the one people get wrong. The library *returns* an address. What
the app does with it is a different question. For a real app you would open the
APK and look for the callers of `unlock`, as described in
[APK and DEX](APK_AND_DEX.md#strings-and-uses).

What does it mean for whoever wrote the library? The check runs on the user's
own device and holds everything needed to make a valid code. The scrambling and
the debugger check cost an analyst minutes. A check that matters belongs on a
server.

## Compare with the source

Now open [`vault.c`](examples/vault.c). Look for what you got right, and for what
could not be recovered: the names, the comments, the `strncmp` that became two
numbers, and the fact that `unlock` returns text.

## If your result looks different

| You see | Likely reason |
|---|---|
| Other addresses | You compiled the library yourself. Follow the names and the order of the calls instead. |
| No `sub_` functions | **Recover Functions** has not been run on this file. |
| Decompiled code laid out differently | The app fell back to its [simpler decompiler](HOW_IT_WORKS.md#the-parts). The logic is the same. |
| `Stopped reading unmapped memory at 0x0` | The function expected a parameter it didn't get. For `hash_name`, fill in **Stack string**. |
| An assistant describes half a function | It asked about an address in the middle. In a stripped library, give the server tools the address where the function *starts*. |

## The method, in short

1. Start with imports, strings and security findings. They are clues, not
   conclusions.
2. Find the entry point and get the overall shape before the details.
3. Rename as soon as you understand something.
4. Turn your reading into a prediction, then run it.
5. Test a case that should fail as well.
6. Check that the run reached the code you meant to test.
7. Write down how you know each thing, and what you don't know.

To automate a step like the decoding in part 8, see
[Writing plugins](PLUGINS.md#example-decode-a-string-the-library-builds-at-run-time).
