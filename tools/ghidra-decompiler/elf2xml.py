"""Turn an ELF .so into the <binaryimage> XML the Ghidra decompiler console reads.

bytechunks come from PT_LOAD segments (offset = p_vaddr so symbol addresses line
up); symbols come from .dynsym. Usage: elf2xml.py in.so out.xml [language-id]
"""
import struct
import sys

LANG = "AARCH64:LE:64:v8A"


def read_elf(path):
    data = open(path, "rb").read()
    assert data[:4] == b"\x7fELF", "not an ELF"
    is64 = data[4] == 2
    assert is64, "64-bit only in this prototype"
    e_machine = struct.unpack_from("<H", data, 18)[0]
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 58)

    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        p_offset, p_vaddr = struct.unpack_from("<QQ", data, off + 8)
        p_filesz = struct.unpack_from("<Q", data, off + 32)[0]
        if p_type == 1 and p_filesz:
            segs.append((p_vaddr, data[p_offset:p_offset + p_filesz]))

    syms = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_type = struct.unpack_from("<I", data, off + 4)[0]
        if sh_type != 11:  # SHT_DYNSYM
            continue
        sh_offset, sh_size = struct.unpack_from("<QQ", data, off + 24)
        sh_link = struct.unpack_from("<I", data, off + 40)[0]
        str_off = sh_offset
        stroff_off = e_shoff + sh_link * e_shentsize
        sh_offset_str = struct.unpack_from("<Q", data, stroff_off + 24)[0]
        n = sh_size // 24
        for j in range(n):
            so = sh_offset + j * 24
            st_name, st_info = struct.unpack_from("<IB", data, so)
            st_value, st_size = struct.unpack_from("<QQ", data, so + 8)
            st_shndx = struct.unpack_from("<H", data, so + 6)[0]
            if st_shndx == 0 or not st_name:
                continue
            end = data.index(b"\0", sh_offset_str + st_name)
            name = data[sh_offset_str + st_name:end].decode("utf-8", "replace")
            kind = st_info & 0xF
            if kind == 2 and st_size:  # STT_FUNC
                syms.append((name, st_value, st_size))
    return e_machine, segs, syms


def main():
    src, dst = sys.argv[1], sys.argv[2]
    lang = sys.argv[3] if len(sys.argv) > 3 else LANG
    _machine, segs, syms = read_elf(src)
    with open(dst, "w") as f:
        f.write(f'<binaryimage arch="{lang}" filename="{src}" space="ram">\n')
        for vaddr, blob in segs:
            f.write(f'  <bytechunk space="ram" offset="0x{vaddr:x}">')
            f.write(blob.hex())
            f.write("</bytechunk>\n")
        for name, addr, _size in syms:
            f.write(f'  <symbol space="ram" offset="0x{addr:x}" name="{name}"/>\n')
        f.write("</binaryimage>\n")
    print(f"{len(segs)} segments, {len(syms)} symbols -> {dst}")


main()
