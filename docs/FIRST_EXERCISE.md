# Your first exercise

You will build a tiny library with a secret in it, then use ELFTrace to find
the secret, test it and change what the program does. It takes about fifteen
minutes. Because you write the library yourself, you can see how close ELFTrace
gets to the original.

You need a computer with the
[Android NDK](https://developer.android.com/ndk/downloads) to compile the
library, and a phone with ELFTrace installed.

## Build the practice library

Save this as `license.c`:

```c
#include <string.h>

__attribute__((noinline))
int check_license(const char *key) {
    return strcmp(key, "ELF-2026-DEMO") == 0;
}

const char *greeting(const char *key) {
    return check_license(key) ? "Full version" : "Trial version";
}
```

`noinline` stops the compiler from copying `check_license` into `greeting`,
which it would otherwise do with a function this small.

Compile it. Replace `$NDK` with the folder of your NDK, and `linux-x86_64` with
`darwin-x86_64` on a Mac:

```sh
$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang \
    -shared -fPIC -O1 -o libdemo.so license.c
```

Copy `libdemo.so` to your phone, for example into the Download folder:

```sh
adb push libdemo.so /sdcard/Download/
```

## 1. Open it

On the **Files** screen tap **Open** and choose `libdemo.so`. Tap the
**Functions** filter.

You will see `check_license` twice. This is normal. The larger one (36 B) is the
function you wrote. The smaller one (16 B) is a *stub*, a few instructions the
compiler adds so that calls can be redirected when the library is loaded.

Tap the 36 B entry.

## 2. Read the code

The **Code** screen shows the instructions. Tap **Decompile** and you get
something like this:

```c
bool check_license(void *param_1)
{
  int iVar1;

  iVar1 = strcmp(param_1,(void *)"ELF-2026-DEMO");
  return iVar1 == 0;
}
```

The function compares what it is given with `ELF-2026-DEMO` and returns true if
they match. The parameter has lost its name, and `int` became `bool`, because
compiled code does not keep that information. The logic is all there.

## 3. Find the secret from the other end

Real libraries have thousands of functions, so you usually start from a clue,
such as a message you saw in the app.

1. Go to **Analysis**, then **Strings**.
2. Type `ELF` into the filter.
3. Tap `ELF-2026-DEMO`. ELFTrace lists the code that uses it: one reference, in
   `check_license`.
4. Tap the reference to jump there.

## 4. Who calls the check?

On the **Code** screen the **Calls** button shows who calls a function and what
it calls.

With the 36 B `check_license` open, tap **Calls**. Under **Callers** you find
`greeting`. In the machine code, `greeting` really calls the 16 B stub, and
ELFTrace follows the stub for you.

You can also move through the code by name. Open `greeting`, tap **Decompile**,
then tap `check_license` in the code. You can open it, rename it, find its uses
or add a note to it.

## 5. Run it

You can run a function without installing or starting anything. ELFTrace uses
an *emulator*, a simulated processor.

1. Open the 36 B `check_license` again.
2. Tap **Run**.
3. In **Stack string** type `wrong`, then tap **Run**. The result shows a return
   value of 0, meaning false.
4. Tap **Run Again** to return to the inputs, change the text to
   `ELF-2026-DEMO` and tap **Run**. The return value is 1.

## 6. Change the behaviour

Now make the check accept anything.

1. In **Disasm**, still in the 36 B `check_license`, tap the first instruction.
2. Under **PATCH**, tap **True**. ELFTrace replaces the start of the function
   with two instructions that return true immediately.
3. Open `greeting`, tap **Run**, enter `wrong` as the stack string and run it.
   The return string is now `Full version`.

To put it back, tap an instruction and choose **Undo**.

## 7. Save the result

Patch it again, tap any instruction and choose **Export**. A new file,
`libdemo_patched.so`, appears in your Download folder. The original is
untouched.

## What you learned

- Disassembly and decompilation show the same code at two levels.
- Strings and references lead you from a clue to the code.
- The emulator checks your understanding before you change anything.
- A patch changes a copy in memory until you export it.

Next, read [Native libraries](NATIVE_LIBRARIES.md) and
[Running and patching code](PATCHING_AND_EMULATION.md). When you want a harder
case, the [advanced walkthrough](ADVANCED_WALKTHROUGH.md) takes apart a library
without names and shows how to interpret each result.
