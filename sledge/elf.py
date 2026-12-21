"""ELF64 (x86-64) loader: static ET_EXEC and dynamic/PIE ET_DYN executables.

Exposes a uniform surface shared with :class:`sledge.macho.MachO`:

    segments, data, entry, symbols, symbol(), is_executable(), text_section(),
    pie_base, imports, extern_stubs, relocations

For dynamic/PIE executables (``ET_DYN`` or binaries with ``.rela.plt``/``.dynsym``),
Sledge maps segments at a deterministic base (``PIE_BASE``), parses dynamic
relocations, and binds imported libc symbols to deterministic stub addresses in
``EXTERN_BASE`` so the concrete and symbolic engines intercept them via
:mod:`sledge.models` without needing to emulate ``ld.so`` or ``glibc``.
"""

from __future__ import annotations

import struct

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_EXEC = 2
ET_DYN = 3
EM_X86_64 = 0x3E
EM_AARCH64 = 0xB7
EM_RISCV = 0xF3
PT_LOAD = 1
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PF_X, PF_W, PF_R = 1, 2, 4
SHT_SYMTAB = 2
SHT_RELA = 4
SHT_DYNSYM = 11
SHF_EXECINSTR = 0x4
R_X86_64_GLOB_DAT = 6
R_X86_64_JUMP_SLOT = 7
R_X86_64_RELATIVE = 8
R_AARCH64_GLOB_DAT = 1025
R_AARCH64_JUMP_SLOT = 1026
R_AARCH64_RELATIVE = 1027
R_RISCV_RELATIVE = 3
R_RISCV_JUMP_SLOT = 5

PIE_BASE = 0x555555554000
EXTERN_BASE = 0x7FFE00000000
EXTERN_STRIDE = 0x10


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

    def __init__(self, path: str, pie_base: int = PIE_BASE):
        self.path = path
        with open(path, "rb") as fh:
            self.data = fh.read()
        self.segments: list[Segment] = []
        self.sections: list[Section] = []
        self.symbols: dict[str, int] = {}
        self.imports: dict[int, str] = {}          # GOT/slot vaddr -> symbol name
        self.extern_stubs: dict[int, str] = {}     # synthetic stub addr -> symbol name
        self.stub_for: dict[str, int] = {}         # symbol name -> synthetic stub addr
        self.reloc_patches: dict[int, int] = {}    # vaddr -> 8-byte relocated value
        self.is_pie = False
        self.is_dynamic = False
        self.stack_executable = False
        self.has_relro = False
        self.pie_base = 0
        self._requested_pie_base = pie_base
        self.entry = 0
        self.arch = "x86_64"
        self._parse()

    def _parse(self) -> None:
        data = self.data
        if len(data) < 64 or data[:4] != ELF_MAGIC:
            raise ELFError("not an ELF file")
        if data[4] != ELFCLASS64 or data[5] != ELFDATA2LSB:
            raise ELFError("only 64-bit little-endian ELF is supported")
        (e_type, e_machine, _version, e_entry, e_phoff, shoff, _flags,
         _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
         e_shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
        if e_machine == EM_X86_64:
            self.arch = "x86_64"
        elif e_machine == EM_AARCH64:
            self.arch = "arm64"
        elif e_machine == EM_RISCV:
            self.arch = "riscv64"
        else:
            raise ELFError(f"expected x86-64, aarch64, or riscv64, e_machine={e_machine:#x}")
        if e_type not in (ET_EXEC, ET_DYN):
            raise ELFError(f"unsupported ELF type {e_type}")
        self.is_pie = (e_type == ET_DYN)
        base = self._requested_pie_base if self.is_pie else 0
        self.pie_base = base
        self.entry = base + e_entry

        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _align = \
                struct.unpack_from("<IIQQQQQQ", data, off)
            if p_type == PT_LOAD:
                self.segments.append(Segment(
                    f"PT_LOAD{i}", base + p_vaddr, p_memsz, p_offset, p_filesz, p_flags))
            elif p_type == PT_GNU_STACK:
                self.stack_executable = bool(p_flags & PF_X)
            elif p_type == PT_GNU_RELRO:
                self.has_relro = True

        # section headers: symbol tables, dynamic relocations, executable sections
        sections = []
        if shoff and e_shnum:
            for i in range(e_shnum):
                off = shoff + i * e_shentsize
                (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link,
                 sh_info, _align, sh_entsize) = struct.unpack_from("<IIQQQQIIQQ", data, off)
                sections.append({"name_off": sh_name, "type": sh_type,
                                 "flags": sh_flags, "addr": base + sh_addr if sh_addr else 0,
                                 "raw_addr": sh_addr,
                                 "offset": sh_offset, "size": sh_size,
                                 "link": sh_link, "info": sh_info,
                                 "entsize": sh_entsize})
        shstr = b""
        if 0 <= e_shstrndx < len(sections):
            sec = sections[e_shstrndx]
            shstr = data[sec["offset"]:sec["offset"] + sec["size"]]

        dynsyms: list[tuple[str, int, int]] = []
        for sec in sections:
            name = self._cstr(shstr, sec["name_off"])
            sec["name"] = name
            if sec["type"] == SHT_SYMTAB:
                self._parse_symbols(sec, sections, base)
            elif sec["type"] == SHT_DYNSYM:
                self.is_dynamic = True
                dynsyms = self._parse_dynsym(sec, sections, base)
            if sec["flags"] & SHF_EXECINSTR and sec["size"]:
                self.sections.append(Section(name, sec["addr"], sec["size"],
                                             sec["offset"]))

        for sec in sections:
            if sec["type"] == SHT_RELA and dynsyms:
                self._parse_rela(sec, dynsyms, base)

        if self.is_dynamic:
            # Always allocate a synthetic return stub for main() via __libc_start_main
            self._alloc_stub("_sledge_exit")

        if not self.segments:
            raise ELFError("no PT_LOAD segments")

    @staticmethod
    def _cstr(blob: bytes, off: int) -> str:
        if not blob or off >= len(blob):
            return ""
        end = blob.find(b"\x00", off)
        return blob[off:end].decode("latin-1") if end >= 0 else ""

    def _alloc_stub(self, name: str) -> int:
        addr = self.stub_for.get(name)
        if addr is None:
            addr = EXTERN_BASE + len(self.stub_for) * EXTERN_STRIDE
            self.stub_for[name] = addr
            self.extern_stubs[addr] = name
        return addr

    def _parse_symbols(self, sec, sections, base: int) -> None:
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
                self.symbols[name] = base + st_value

    def _parse_dynsym(self, sec, sections, base: int) -> list[tuple[str, int, int]]:
        data = self.data
        strsec = sections[sec["link"]] if sec["link"] < len(sections) else None
        strtab = data[strsec["offset"]:strsec["offset"] + strsec["size"]] if strsec else b""
        entsize = sec["entsize"] or 24
        count = sec["size"] // entsize
        out: list[tuple[str, int, int]] = []
        for i in range(count):
            off = sec["offset"] + i * entsize
            st_name, _st_info, _other, st_shndx, st_value, _size = \
                struct.unpack_from("<IBBHQQ", data, off)
            name = self._cstr(strtab, st_name)
            val = base + st_value if st_shndx != 0 else 0
            if name and st_shndx != 0 and name not in self.symbols:
                self.symbols[name] = val
            out.append((name, st_shndx, val))
        return out

    def _parse_rela(self, sec, dynsyms: list[tuple[str, int, int]], base: int) -> None:
        data = self.data
        entsize = sec["entsize"] or 24
        count = sec["size"] // entsize
        if self.arch == "arm64":
            rel_type = R_AARCH64_RELATIVE
            slot_types = (R_AARCH64_JUMP_SLOT, R_AARCH64_GLOB_DAT)
        elif self.arch == "riscv64":
            rel_type = R_RISCV_RELATIVE
            slot_types = (R_RISCV_JUMP_SLOT,)
        else:
            rel_type = R_X86_64_RELATIVE
            slot_types = (R_X86_64_JUMP_SLOT, R_X86_64_GLOB_DAT)
        for i in range(count):
            off = sec["offset"] + i * entsize
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
            r_type = r_info & 0xFFFFFFFF
            r_sym = r_info >> 32
            slot_addr = base + r_offset
            if r_type == rel_type:
                self.reloc_patches[slot_addr] = (base + r_addend) & 0xFFFFFFFFFFFFFFFF
            elif r_type in slot_types:
                if 0 <= r_sym < len(dynsyms):
                    sym_name, st_shndx, val = dynsyms[r_sym]
                    if sym_name:
                        clean = sym_name.split("@", 1)[0]
                        if st_shndx == 0:
                            stub = self._alloc_stub(clean)
                            self.imports[slot_addr] = clean
                            self.reloc_patches[slot_addr] = stub
                        else:
                            self.reloc_patches[slot_addr] = val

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
        if addr in self.extern_stubs:
            return True
        return any(seg.contains(addr) and seg.prot & PF_X for seg in self.segments)

    def symbol(self, name: str) -> int:
        if name in self.symbols:
            return self.symbols[name]
        for key, value in self.symbols.items():
            if key.lstrip("_") == name.lstrip("_"):
                return value
        if name in self.stub_for:
            return self.stub_for[name]
        raise KeyError(name)

    def __repr__(self):
        kind = "PIE" if self.is_pie else "EXEC"
        return (f"<ELF {self.path} {kind} entry={self.entry:#x} "
                f"segments={len(self.segments)} imports={len(self.stub_for)}>")
