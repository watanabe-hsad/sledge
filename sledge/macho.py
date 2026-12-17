"""Minimal Mach-O (64-bit) reader: segments, entry point, symbols.

Only what the loader needs: LC_SEGMENT_64, LC_MAIN / LC_UNIXTHREAD, LC_SYMTAB.
"""

from __future__ import annotations

import struct

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_UNIXTHREAD = 0x5
LC_MAIN = 0x80000028
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C
MH_MAGIC_64 = 0xFEEDFACF
VM_PROT_EXECUTE = 0x4
VM_PROT_WRITE = 0x2
VM_PROT_READ = 0x1


class MachOError(Exception):
    pass


class Segment:
    __slots__ = ("name", "vmaddr", "vmsize", "fileoff", "filesize", "prot", "sections")

    def __init__(self, name, vmaddr, vmsize, fileoff, filesize, prot):
        self.name = name
        self.vmaddr = vmaddr
        self.vmsize = vmsize
        self.fileoff = fileoff
        self.filesize = filesize
        self.prot = prot
        self.sections: list[Section] = []

    def contains(self, addr: int) -> bool:
        return self.vmaddr <= addr < self.vmaddr + self.vmsize

    def __repr__(self):
        return (f"<Segment {self.name} {self.vmaddr:#x}+{self.vmsize:#x} "
                f"file {self.fileoff:#x}+{self.filesize:#x} prot={self.prot}>")


class Section:
    __slots__ = ("segname", "name", "addr", "size", "offset")

    def __init__(self, segname, name, addr, size, offset):
        self.segname = segname
        self.name = name
        self.addr = addr
        self.size = size
        self.offset = offset

    def __repr__(self):
        return f"<Section {self.segname},{self.name} {self.addr:#x}+{self.size:#x}>"


class MachO:
    abi = "macho"

    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as fh:
            self.data = fh.read()
        self.segments: list[Segment] = []
        self.symbols: dict[str, int] = {}
        self.entry: int | None = None
        self.arch: str = "x86_64"
        self._parse()

    # ------------------------------------------------------------------ parse
    def _parse(self) -> None:
        data = self.data
        if len(data) < 32:
            raise MachOError("file too small")
        magic = struct.unpack_from("<I", data, 0)[0]
        if magic != MH_MAGIC_64:
            raise MachOError(f"not a 64-bit Mach-O (magic {magic:#x})")
        cputype, _cpusub, _filetype, ncmds, _sizeofcmds, _flags, _res = \
            struct.unpack_from("<iiIIIII", data, 4)
        if cputype == CPU_TYPE_X86_64:
            self.arch = "x86_64"
        elif cputype == CPU_TYPE_ARM64:
            self.arch = "arm64"
        else:
            raise MachOError(f"expected x86_64 or arm64, cputype={cputype:#x}")
        off = 32
        symtab = None
        thread_entry = None
        main_entry_off = None
        for _ in range(ncmds):
            if off + 8 > len(data):
                raise MachOError("truncated load commands")
            cmd, cmdsize = struct.unpack_from("<II", data, off)
            if cmdsize < 8:
                raise MachOError("bad load command size")
            if cmd == LC_SEGMENT_64:
                name = data[off + 8:off + 24].split(b"\x00")[0].decode("latin-1")
                (vmaddr, vmsize, fileoff, filesize, _maxprot, initprot,
                 nsects, _sflags) = struct.unpack_from("<QQQQiiII", data, off + 24)
                segment = Segment(name, vmaddr, vmsize, fileoff, filesize, initprot)
                sec_off = off + 72
                for _ in range(nsects):
                    sname = data[sec_off:sec_off + 16].split(b"\x00")[0].decode("latin-1")
                    sseg = data[sec_off + 16:sec_off + 32].split(b"\x00")[0].decode("latin-1")
                    saddr, ssize, soff = struct.unpack_from("<QQI", data, sec_off + 32)
                    segment.sections.append(Section(sseg, sname, saddr, ssize, soff))
                    sec_off += 80
                self.segments.append(segment)
            elif cmd == LC_SYMTAB:
                symoff, nsyms, stroff, _strsize = struct.unpack_from("<IIII", data, off + 8)
                symtab = (symoff, nsyms, stroff)
            elif cmd == LC_MAIN:
                main_entry_off = struct.unpack_from("<Q", data, off + 8)[0]
            elif cmd == LC_UNIXTHREAD:
                if off + 16 + 16 * 8 <= len(data) + 8:
                    # x86_THREAD_STATE64: 16 GPRs then rip
                    try:
                        thread_entry = struct.unpack_from("<Q", data, off + 16 + 16 * 8)[0]
                    except struct.error:
                        thread_entry = None
            off += cmdsize
        if symtab:
            self._parse_symbols(*symtab)
        if main_entry_off is not None:
            self.entry = self._fileoff_to_vaddr(main_entry_off)
        if self.entry is None and thread_entry:
            self.entry = thread_entry
        if self.entry is None and "__start" in self.symbols:
            self.entry = self.symbols["__start"]
        if self.entry is None:
            raise MachOError("no entry point found")

    def _fileoff_to_vaddr(self, fileoff: int) -> int | None:
        for seg in self.segments:
            if seg.fileoff <= fileoff < seg.fileoff + seg.filesize:
                return seg.vmaddr + (fileoff - seg.fileoff)
        return None

    def _parse_symbols(self, symoff: int, nsyms: int, stroff: int) -> None:
        data = self.data
        for i in range(nsyms):
            at = symoff + i * 16
            if at + 16 > len(data):
                break
            strx, ntype, _sect, _desc, value = struct.unpack_from("<IBBHQ", data, at)
            if ntype & 0xE == 0:      # N_UNDF
                continue
            end = data.find(b"\x00", stroff + strx)
            if end < 0:
                continue
            name = data[stroff + strx:end].decode("latin-1")
            if name:
                self.symbols[name] = value

    # --------------------------------------------------------------- helpers
    def text_segment(self) -> Segment:
        for seg in self.segments:
            if seg.name == "__TEXT" and seg.filesize:
                return seg
        raise MachOError("no __TEXT segment")

    def text_section(self) -> "Section":
        for seg in self.segments:
            for sec in seg.sections:
                if sec.name == "__text":
                    return sec
        raise MachOError("no __text section")

    def is_executable(self, addr: int) -> bool:
        return any(seg.contains(addr) and seg.prot & VM_PROT_EXECUTE
                   for seg in self.segments)

    def symbol(self, name: str) -> int:
        try:
            return self.symbols[name]
        except KeyError:
            # accept both mangled and user-facing spelling
            for key, value in self.symbols.items():
                if key.lstrip("_") == name.lstrip("_"):
                    return value
        raise KeyError(name)

    def __repr__(self) -> str:
        return (f"<MachO {self.path} entry={self.entry:#x} "
                f"segments={[s.name for s in self.segments]}>")
