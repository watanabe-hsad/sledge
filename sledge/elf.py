"""Minimal ELF64 (x86-64) reader: PT_LOAD segments, symbols, entry point.

Exposes the same surface as :class:`sledge.macho.MachO` so the interpreter and
symbolic engine are format-agnostic:

    segments, data, entry, symbols, symbol(), is_executable(), text_section()

Like the Mach-O loader this is a *static* loader: dynamic executables are
rejected instead of being approximated (their libc/ld.so startup is out of
scope).
"""

from __future__ import annotations

import struct

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_EXEC = 2
ET_DYN = 3
EM_X86_64 = 0x3E
PT_LOAD = 1
PF_X, PF_W, PF_R = 1, 2, 4
SHT_SYMTAB = 2
SHF_EXECINSTR = 0x4


class ELFError(Exception):
    pass


class Segment:
    __slots__ = ("name", "vmaddr", "vmsize", "fileoff", "filesize", "prot")

    def __init__(self, name, vmaddr, vmsize, fileoff, filesize, prot):
        self.name = name
        self.vmaddr = vmaddr
        self.vmsize = vmsize
        self.fileoff = fileoff
        self.filesize = filesize
        self.prot = prot

    def contains(self, addr: int) -> bool:
        return self.vmaddr <= addr < self.vmaddr + self.vmsize

    def __repr__(self):
        return f"<Segment {self.name} {self.vmaddr:#x}+{self.vmsize:#x} prot={self.prot}>"


class Section:
    __slots__ = ("name", "addr", "size", "offset")

    def __init__(self, name, addr, size, offset):
        self.name = name
        self.addr = addr
        self.size = size
        self.offset = offset

    def __repr__(self):
        return f"<Section {self.name} {self.addr:#x}+{self.size:#x}>"


class ELF:
    abi = "linux"

    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as fh:
            self.data = fh.read()
        self.segments: list[Segment] = []
        self.sections: list[Section] = []
        self.symbols: dict[str, int] = {}
        self.entry = 0
        self._parse()

    def _parse(self) -> None:
        data = self.data
        if len(data) < 64 or data[:4] != ELF_MAGIC:
            raise ELFError("not an ELF file")
        if data[4] != ELFCLASS64 or data[5] != ELFDATA2LSB:
            raise ELFError("only 64-bit little-endian ELF is supported")
        (e_type, e_machine, _version, e_entry, e_phoff, _shoff, _flags,
         _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
         e_shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
        if e_machine != EM_X86_64:
            raise ELFError(f"expected x86-64, e_machine={e_machine:#x}")
        if e_type == ET_DYN:
            raise ELFError("PIE/dynamic executables are not supported "
                           "(only static ET_EXEC binaries)")
        shoff = struct.unpack_from("<Q", data, 40)[0]
        self.entry = e_entry
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _align = \
                struct.unpack_from("<IIQQQQQQ", data, off)
            if p_type == PT_LOAD:
                self.segments.append(Segment(
                    f"PT_LOAD{i}", p_vaddr, p_memsz, p_offset, p_filesz, p_flags))
        # section headers: symbol table + executable section
        sections = []
        for i in range(e_shnum):
            off = shoff + i * e_shentsize
            (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link,
             _info, _align, sh_entsize) = struct.unpack_from("<IIQQQQIIQQ", data, off)
            sections.append({"name_off": sh_name, "type": sh_type,
                             "flags": sh_flags, "addr": sh_addr,
                             "offset": sh_offset, "size": sh_size,
                             "link": sh_link, "entsize": sh_entsize})
        shstr = b""
        if 0 <= e_shstrndx < len(sections):
            sec = sections[e_shstrndx]
            shstr = data[sec["offset"]:sec["offset"] + sec["size"]]
        for sec in sections:
            name = self._cstr(shstr, sec["name_off"])
            if sec["type"] == SHT_SYMTAB:
                self._parse_symbols(sec, sections)
            if sec["flags"] & SHF_EXECINSTR and sec["size"]:
                self.sections.append(Section(name, sec["addr"], sec["size"],
                                             sec["offset"]))
        if not self.segments:
            raise ELFError("no PT_LOAD segments")

    @staticmethod
    def _cstr(blob: bytes, off: int) -> str:
        if not blob or off >= len(blob):
            return ""
        end = blob.find(b"\x00", off)
        return blob[off:end].decode("latin-1") if end >= 0 else ""

    def _parse_symbols(self, sec, sections) -> None:
        data = self.data
        strsec = sections[sec["link"]] if sec["link"] < len(sections) else None
        if not strsec:
            return
        strtab = data[strsec["offset"]:strsec["offset"] + strsec["size"]]
        entsize = sec["entsize"] or 24
        count = sec["size"] // entsize
        for i in range(count):
            off = sec["offset"] + i * entsize
            st_name, st_info, _other, st_shndx, st_value, _size = \
                struct.unpack_from("<IBBHQQ", data, off)
            if st_shndx == 0:      # undefined
                continue
            if (st_info & 0xF) == 4:   # STT_FILE
                continue
            name = self._cstr(strtab, st_name)
            if name:
                self.symbols[name] = st_value

    # ------------------------------------------------------------- interface
    def text_section(self) -> Section:
        if self.sections:
            for sec in self.sections:
                if sec.name == ".text":
                    return sec
            return self.sections[0]
        seg = min(self.segments, key=lambda s: s.vmaddr)
        return Section(".text", seg.vmaddr, seg.filesize, seg.fileoff)

    def is_executable(self, addr: int) -> bool:
        return any(seg.contains(addr) and seg.prot & PF_X for seg in self.segments)

    def symbol(self, name: str) -> int:
        if name in self.symbols:
            return self.symbols[name]
        for key, value in self.symbols.items():
            if key.lstrip("_") == name.lstrip("_"):
                return value
        raise KeyError(name)

    def __repr__(self):
        return f"<ELF {self.path} entry={self.entry:#x} segments={len(self.segments)}>"
