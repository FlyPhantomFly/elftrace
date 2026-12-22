#!/usr/bin/env python3
"""Fail if a native library cannot be loaded on a 16 KB page-size device.

Two separate requirements, and both are checked here:

* the ELF itself must be linked with 16 KB segments (every PT_LOAD p_align
  >= 0x4000), which is `-Wl,-z,max-page-size=16384` for cargo and the NDK;
* when the library is stored uncompressed in the APK (extractNativeLibs=false,
  what this app shipped up to 3.0.0), its data must start on a 16 KB boundary
  so the loader can mmap it in place. AGP does this with `zipalign -P 16`.
  A compressed library (3.1.0 extracts them at install, for the decompiler
  helper executable) needs only the first check.

Usage: tools/check_native_alignment.py app-release.apk [more.apk ...]
                                              [path/to/lib.so ...]
Exit status is 0 only when every library passes.
"""
import os
import struct
import sys
import zipfile

PAGE = 0x4000
PT_LOAD = 1


class Bad(Exception):
    pass


def elf_load_aligns(read_at):
    head = read_at(0, 64)
    if head[:4] != b"\x7fELF":
        raise Bad("not an ELF file")
    endian = "<" if head[5] == 1 else ">"
    if head[4] == 2:
        phoff = struct.unpack(endian + "Q", head[32:40])[0]
        entsize, phnum = struct.unpack(endian + "HH", head[54:58])
        align_at, align_as = 48, "Q"
    elif head[4] == 1:
        phoff = struct.unpack(endian + "I", head[28:32])[0]
        entsize, phnum = struct.unpack(endian + "HH", head[42:46])
        align_at, align_as = 28, "I"
    else:
        raise Bad("unknown ELF class")
    if phoff == 0 or phnum == 0:
        raise Bad("no program headers")
    table = read_at(phoff, entsize * phnum)
    aligns = []
    for i in range(phnum):
        ent = table[i * entsize:(i + 1) * entsize]
        if len(ent) < entsize:
            raise Bad("truncated program header table")
        if struct.unpack(endian + "I", ent[0:4])[0] == PT_LOAD:
            aligns.append(struct.unpack_from(endian + align_as, ent, align_at)[0])
    if not aligns:
        raise Bad("no PT_LOAD segments")
    return aligns


def check_elf(read_at, label, problems):
    try:
        aligns = elf_load_aligns(read_at)
    except Bad as e:
        problems.append(f"{label}: {e}")
        return
    small = [a for a in aligns if a < PAGE]
    if small:
        problems.append(
            f"{label}: segment alignment {', '.join(hex(a) for a in small)}"
            " — link with -Wl,-z,max-page-size=16384"
        )


def file_reader(f):
    def read_at(off, size):
        f.seek(off)
        return f.read(size)
    return read_at


def blob_reader(data):
    def read_at(off, size):
        return data[off:off + size]
    return read_at


def check_apk(path, problems, notes):
    z = zipfile.ZipFile(path)
    libs = [i for i in z.infolist() if i.filename.startswith("lib/") and i.filename.endswith(".so")]
    if not libs:
        problems.append(f"{path}: no lib/*/*.so entries")
        return
    with open(path, "rb") as raw:
        for info in libs:
            label = f"{path}!{info.filename}"
            if info.compress_type != zipfile.ZIP_STORED:
                # Extracted at install (useLegacyPackaging, which 3.1.0 needs
                # for the decompiler helper executable): the loader maps the
                # extracted file, so only the ELF segments must be aligned.
                pass
            else:
                raw.seek(info.header_offset)
                local = raw.read(30)
                if local[:4] != b"PK\x03\x04":
                    problems.append(f"{label}: bad local file header")
                    continue
                namelen, extralen = struct.unpack("<HH", local[26:30])
                data_at = info.header_offset + 30 + namelen + extralen
                if data_at % PAGE:
                    problems.append(
                        f"{label}: data offset {data_at} is not 16 KB aligned"
                        " (zipalign -P 16 / AGP alignment)"
                    )
            entry = z.open(info)
            try:
                check_elf(file_reader(entry), label, problems)
            except (OSError, ValueError):
                check_elf(blob_reader(entry.read()), label, problems)
            notes.append(f"{info.filename} ({info.file_size} B)")


def main(argv):
    if not argv:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    problems, notes = [], []
    for path in argv:
        if not os.path.isfile(path):
            problems.append(f"{path}: no such file")
            continue
        if zipfile.is_zipfile(path):
            check_apk(path, problems, notes)
        else:
            with open(path, "rb") as f:
                check_elf(file_reader(f), path, problems)
    for line in problems:
        print("FAIL " + line, file=sys.stderr)
    if problems:
        print(f"{len(problems)} problem(s)", file=sys.stderr)
        return 1
    for line in notes:
        print("ok   " + line)
    print(f"all native libraries are 16 KB aligned ({len(argv)} input(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
