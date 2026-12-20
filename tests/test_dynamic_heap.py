"""Tests for PIE/dynamic ELF64 loading, PLT/GOT interception, Shadow Heap
memory-safety detection (OOB, UAF, double-free, stack canary), and concolic
symbolic-address path constraint soundness."""

import os
import struct
import tempfile
import unittest

from sledge.cpu import CPU
from sledge.elf import ELF, PIE_BASE
from sledge.sym import SymbolicExecutor


def build_dynamic_pie_elf(code: bytes, imports: list[str], entry_off: int = 0) -> bytes:
    """Assemble a valid minimal x86-64 PIE (ET_DYN) ELF with .text, .got.plt,
    .dynsym, .dynstr, and .rela.plt so Sledge exercises the real dynamic loader.

    Layout (all inside one RWX PT_LOAD for compact test generation):
      0x0000..0x0100 : ELF64 header + 1 PT_LOAD program header
      0x1000..       : .text (machine code)
      0x2000..       : .got.plt (8 bytes per imported symbol, filled via .rela.plt)
      0x3000..       : .dynstr, .dynsym, .rela.plt, .shstrtab, section headers
    """
    text_vaddr = 0x1000
    got_vaddr = 0x2000
    meta_off = 0x3000

    # .dynstr
    dynstr = bytearray(b"\x00")
    sym_name_offs = []
    for name in imports:
        sym_name_offs.append(len(dynstr))
        dynstr += name.encode("ascii") + b"\x00"

    # .dynsym (entry 0 is STN_UNDEF)
    dynsym = bytearray(24)
    for noff in sym_name_offs:
        # st_name, st_info (STB_GLOBAL<<4 | STT_FUNC=0x12), st_other, st_shndx=0, st_value=0, st_size=0
        dynsym += struct.pack("<IBBHQQ", noff, 0x12, 0, 0, 0, 0)

    # .rela.plt (R_X86_64_JUMP_SLOT = 7)
    rela = bytearray()
    for idx in range(len(imports)):
        r_offset = got_vaddr + idx * 8
        r_info = ((idx + 1) << 32) | 7
        rela += struct.pack("<QQq", r_offset, r_info, 0)

    # .shstrtab
    shstr = b"\x00.text\x00.got.plt\x00.dynstr\x00.dynsym\x00.rela.plt\x00.shstrtab\x00"
    sh_names = {}
    pos = 1
    for nm in (".text", ".got.plt", ".dynstr", ".dynsym", ".rela.plt", ".shstrtab"):
        sh_names[nm] = pos
        pos += len(nm) + 1

    blob = bytearray(meta_off)
    blob[text_vaddr:text_vaddr + len(code)] = code

    dynstr_off = len(blob)
    blob += dynstr
    while len(blob) % 8:
        blob.append(0)
    dynsym_off = len(blob)
    blob += dynsym
    rela_off = len(blob)
    blob += rela
    shstr_off = len(blob)
    blob += shstr
    while len(blob) % 8:
        blob.append(0)
    shoff = len(blob)

    # Section headers:
    # 0: NULL, 1: .text, 2: .got.plt, 3: .dynstr, 4: .dynsym, 5: .rela.plt, 6: .shstrtab
    shdrs = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sh_names[".text"], 1, 0x6, text_vaddr, text_vaddr, len(code), 0, 0, 16, 0),
        (sh_names[".got.plt"], 1, 0x3, got_vaddr, got_vaddr, max(8, len(imports) * 8), 0, 0, 8, 8),
        (sh_names[".dynstr"], 3, 0x2, dynstr_off, dynstr_off, len(dynstr), 0, 0, 1, 0),
        (sh_names[".dynsym"], 11, 0x2, dynsym_off, dynsym_off, len(dynsym), 3, 1, 8, 24),
        (sh_names[".rela.plt"], 4, 0x2, rela_off, rela_off, len(rela), 4, 2, 8, 24),
        (sh_names[".shstrtab"], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
    ]
    for sh in shdrs:
        blob += struct.pack("<IIQQQQIIQQ", *sh)

    # ELF64 header (ET_DYN = 3, EM_X86_64 = 0x3E)
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,                      # ET_DYN (PIE)
        0x3E,                   # EM_X86_64
        1,                      # EV_CURRENT
        text_vaddr + entry_off, # e_entry
        64,                     # e_phoff
        shoff,                  # e_shoff
        0,                      # e_flags
        64,                     # e_ehsize
        56,                     # e_phentsize
        1,                      # e_phnum
        64,                     # e_shentsize
        len(shdrs),             # e_shnum
        6,                      # e_shstrndx
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,                      # PT_LOAD
        7,                      # PF_R | PF_W | PF_X
        0,                      # p_offset
        0,                      # p_vaddr
        0,                      # p_paddr
        meta_off,               # p_filesz
        meta_off,               # p_memsz
        0x1000,                 # p_align
    )
    blob[0:64] = ehdr
    blob[64:120] = phdr
    return bytes(blob)


def call_got(pc: int, slot_idx: int) -> bytes:
    """Emit `call qword ptr [rip + disp32]` targeting GOT slot `slot_idx` at 0x2000."""
    next_pc = pc + 6
    target = 0x2000 + slot_idx * 8
    disp = target - next_pc
    return b"\xff\x15" + struct.pack("<i", disp)


class DynamicPIEAndShadowHeapTest(unittest.TestCase):
    def _load_elf(self, code: bytes, imports: list[str]) -> ELF:
        raw = build_dynamic_pie_elf(code, imports)
        with tempfile.NamedTemporaryFile(suffix=".elf", delete=False) as tf:
            tf.write(raw)
            path = tf.name
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        return ELF(path)

    def test_pie_loader_and_heap_oob_detection(self):
        # Imports: [0]=malloc, [1]=read, [2]=exit
        # Code:
        #   p = malloc(16)
        #   read(0, stack_len_buf, 1)
        #   n = byte [rsp]
        #   read(0, p, n)   -> overflows when n > 16!
        #   exit(0)
        c = bytearray()
        pc = 0x1000
        def emit(b: bytes):
            nonlocal pc
            c.extend(b)
            pc += len(b)

        emit(b"\x48\x83\xec\x20")               # sub rsp, 0x20
        emit(b"\xbf\x10\x00\x00\x00")           # mov edi, 16
        emit(call_got(pc, 0))                   # call [malloc@GOT]
        emit(b"\x48\x89\xc3")                   # mov rbx, rax (chunk ptr)
        # read(0, rsp, 1)
        emit(b"\x31\xff")                       # xor edi, edi
        emit(b"\x48\x89\xe6")                   # mov rsi, rsp
        emit(b"\xba\x01\x00\x00\x00")           # mov edx, 1
        emit(call_got(pc, 1))                   # call [read@GOT]
        # if byte [rsp] == 0x20: read(0, rbx, 24)  -> triggers heap_oob_write!
        emit(b"\x80\x3c\x24\x20")               # cmp byte [rsp], 0x20
        emit(b"\x75\x10")                       # jne +16 (skip to exit)
        emit(b"\x31\xff")                       # xor edi, edi          (2)
        emit(b"\x48\x89\xde")                   # mov rsi, rbx          (3)
        emit(b"\xba\x18\x00\x00\x00")           # mov edx, 24           (5)
        emit(call_got(pc, 1))                   # call [read@GOT]       (6) -> total 16 bytes
        emit(b"\x31\xff")                       # xor edi, edi
        emit(call_got(pc, 2))                   # call [exit@GOT]

        img = self._load_elf(bytes(c), ["malloc", "read", "exit"])
        self.assertTrue(img.is_pie)
        self.assertEqual(img.pie_base, PIE_BASE)
        self.assertTrue({"malloc", "read", "exit"} <= set(img.stub_for.keys()))

        res = SymbolicExecutor(img, input_size=32).explore("bug")
        self.assertTrue(res["found"])
        self.assertTrue(res["verified"])
        self.assertEqual(res["bug"]["kind"], "heap_oob_write")
        self.assertEqual(res["input"][0], 0x20)

    def test_guarded_heap_uaf_detection(self):
        # Imports: [0]=malloc, [1]=free, [2]=read, [3]=exit
        # Code:
        #   p = malloc(32)
        #   read(0, rsp, 1)
        #   if byte [rsp] == 0x42: free(p)
        #   byte [p] = 0x99   -> UAF iff byte [rsp] == 0x42!
        #   exit(0)
        c = bytearray()
        pc = 0x1000
        def emit(b: bytes):
            nonlocal pc
            c.extend(b)
            pc += len(b)

        emit(b"\x48\x83\xec\x10")               # sub rsp, 0x10
        emit(b"\xbf\x20\x00\x00\x00")           # mov edi, 32
        emit(call_got(pc, 0))                   # malloc
        emit(b"\x48\x89\xc3")                   # mov rbx, rax
        emit(b"\x31\xff")                       # xor edi, edi
        emit(b"\x48\x89\xe6")                   # mov rsi, rsp
        emit(b"\xba\x01\x00\x00\x00")           # mov edx, 1
        emit(call_got(pc, 2))                   # read
        emit(b"\x80\x3c\x24\x42")               # cmp byte [rsp], 0x42
        emit(b"\x75\x09")                       # jne +9
        emit(b"\x48\x89\xdf")                   # mov rdi, rbx          (3)
        emit(call_got(pc, 1))                   # free                  (6) -> total 9
        emit(b"\xc6\x03\x99")                   # mov byte [rbx], 0x99
        emit(b"\x31\xff")                       # xor edi, edi
        emit(call_got(pc, 3))                   # exit

        img = self._load_elf(bytes(c), ["malloc", "free", "read", "exit"])
        res = SymbolicExecutor(img, input_size=8).explore("bug")
        self.assertTrue(res["found"])
        self.assertTrue(res["verified"])
        self.assertEqual(res["bug"]["kind"], "heap_uaf_write")
        self.assertEqual(res["input"][0], 0x42)

    def test_double_free_detection(self):
        # Imports: [0]=malloc, [1]=free, [2]=read, [3]=exit
        c = bytearray()
        pc = 0x1000
        def emit(b: bytes):
            nonlocal pc
            c.extend(b)
            pc += len(b)

        emit(b"\x48\x83\xec\x10")               # sub rsp, 0x10
        emit(b"\xbf\x10\x00\x00\x00")           # mov edi, 16
        emit(call_got(pc, 0))                   # malloc
        emit(b"\x48\x89\xc3")                   # mov rbx, rax
        emit(b"\x48\x89\xdf")                   # mov rdi, rbx
        emit(call_got(pc, 1))                   # free(p)
        emit(b"\x31\xff")                       # xor edi, edi
        emit(b"\x48\x89\xe6")                   # mov rsi, rsp
        emit(b"\xba\x01\x00\x00\x00")           # mov edx, 1
        emit(call_got(pc, 2))                   # read
        emit(b"\x80\x3c\x24\x77")               # cmp byte [rsp], 0x77
        emit(b"\x75\x09")                       # jne +9
        emit(b"\x48\x89\xdf")                   # mov rdi, rbx          (3)
        emit(call_got(pc, 1))                   # free(p) again!        (6)
        emit(b"\x31\xff")                       # xor edi, edi
        emit(call_got(pc, 3))                   # exit

        img = self._load_elf(bytes(c), ["malloc", "free", "read", "exit"])
        res = SymbolicExecutor(img, input_size=8).explore("bug")
        self.assertTrue(res["found"])
        self.assertTrue(res["verified"])
        self.assertEqual(res["bug"]["kind"], "heap_double_free")
        self.assertEqual(res["input"][0], 0x77)

    def test_stack_canary_fs28_detection(self):
        # Imports: [0]=read, [1]=__stack_chk_fail, [2]=exit
        # Prologue saves fs:0x28 at [rsp+8]; read(0, rsp, 16) overwrites it; epilogue checks it!
        c = bytearray()
        pc = 0x1000
        def emit(b: bytes):
            nonlocal pc
            c.extend(b)
            pc += len(b)

        emit(b"\x48\x83\xec\x18")               # sub rsp, 0x18
        emit(b"\x64\x48\x8b\x04\x25\x28\x00\x00\x00")  # mov rax, qword fs:[0x28]
        emit(b"\x48\x89\x44\x24\x08")           # mov [rsp+8], rax
        emit(b"\x31\xff")                       # xor edi, edi
        emit(b"\x48\x89\xe6")                   # mov rsi, rsp
        emit(b"\xba\x10\x00\x00\x00")           # mov edx, 16
        emit(call_got(pc, 0))                   # read(0, rsp, 16)
        emit(b"\x48\x8b\x44\x24\x08")           # mov rax, [rsp+8]
        emit(b"\x64\x48\x33\x04\x25\x28\x00\x00\x00")  # xor rax, qword fs:[0x28]
        emit(b"\x74\x06")                       # je +6 (skip fail)
        emit(call_got(pc, 1))                   # call [__stack_chk_fail@GOT] (6)
        emit(b"\x31\xff")                       # xor edi, edi
        emit(call_got(pc, 2))                   # exit

        img = self._load_elf(bytes(c), ["read", "__stack_chk_fail", "exit"])
        res = SymbolicExecutor(img, input_size=16).explore("bug")
        self.assertTrue(res["found"])
        self.assertTrue(res["verified"])
        self.assertEqual(res["bug"]["kind"], "stack_canary_corrupted")
        self.assertEqual(CPU(img, res["input"]).run().status, "bug")


if __name__ == "__main__":
    unittest.main()
