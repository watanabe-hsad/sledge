"""Tests for CoWMemory, Micro-IR lifting, block summarization, and extended x86-64."""

import unittest

from sledge import bv, ir, lift_x86, x86
from sledge.cpu import CPU, Memory
from sledge.memory import CoWMemory


class StubImage:
    abi = "linux"

    def __init__(self, code: bytes, entry: int = 0x401000):
        self.entry = entry
        self.segments = []
        self.data = b""
        self.symbols = {"_start": entry}
        self._code = code

    def is_executable(self, addr: int) -> bool:
        return self.entry <= addr < self.entry + len(self._code)


def run_snippet(code: bytes) -> CPU:
    img = StubImage(code)
    cpu = CPU(img, max_steps=200)
    cpu.mem.write(img.entry, code)
    cpu.run()
    return cpu


class CoWMemoryTest(unittest.TestCase):
    def test_clone_isolates_writes_and_shares_clean_pages(self):
        m1 = CoWMemory()
        m1[0x1000] = bv.const(0xAA, 8)
        m1[0x2000] = bv.const(0xBB, 8)
        m2 = m1.clone()
        # Clean page 0x2000 is shared by identity
        self.assertIs(m1._pages[0x2000 >> CoWMemory.PAGE_BITS],
                      m2._pages[0x2000 >> CoWMemory.PAGE_BITS])
        # Writing page 0x1000 in m2 triggers copy-on-write only for that page
        m2[0x1000] = bv.const(0xCC, 8)
        self.assertEqual(bv.cval(m1[0x1000]), 0xAA)
        self.assertEqual(bv.cval(m2[0x1000]), 0xCC)
        self.assertIsNot(m1._pages[0x1000 >> CoWMemory.PAGE_BITS],
                         m2._pages[0x1000 >> CoWMemory.PAGE_BITS])
        self.assertIs(m1._pages[0x2000 >> CoWMemory.PAGE_BITS],
                      m2._pages[0x2000 >> CoWMemory.PAGE_BITS])


class ExtendedX86AndIRTest(unittest.TestCase):
    def test_endbr64_bswap_xchg_div_xmm(self):
        code = bytes.fromhex(
            "f30f1efa"                  # endbr64 (nop)
            "b878563412"                # mov eax, 0x12345678
            "0fc8"                      # bswap eax -> 0x78563412
            "bb10000000"                # mov ebx, 16
            "87d8"                      # xchg eax, ebx -> eax=16, ebx=0x78563412
            "31d2"                      # xor edx, edx
            "b905000000"                # mov ecx, 5
            "f7f1"                      # div ecx -> eax=3, edx=1
            "660fefc0"                  # pxor xmm0, xmm0
            "b83c000000"                # mov eax, 60 (exit)
            "31ff"                      # xor edi, edi
            "0f05"                      # syscall
        )
        cpu = run_snippet(code)
        self.assertEqual(cpu.regs[3], 0x78563412)   # rbx
        self.assertEqual(cpu.regs[2], 1)            # rdx (remainder 16 % 5)
        self.assertEqual(cpu.xmm[0], 0)

    def test_rep_stosb_and_rep_movsb(self):
        code = bytes.fromhex(
            "488d7c24e0"                # lea rdi, [rsp-0x20]
            "b041"                      # mov al, 0x41 ('A')
            "b908000000"                # mov ecx, 8
            "f3aa"                      # rep stosb
            "488d7424e0"                # lea rsi, [rsp-0x20]
            "488d7c24d0"                # lea rdi, [rsp-0x30]
            "b908000000"                # mov ecx, 8
            "f3a4"                      # rep movsb
            "b83c000000"                # mov eax, 60
            "31ff"                      # xor edi, edi
            "0f05"                      # syscall
        )
        cpu = run_snippet(code)
        sp = 0x7FF000000000
        self.assertEqual(cpu.mem.read(sp - 0x20, 8), b"AAAAAAAA")
        self.assertEqual(cpu.mem.read(sp - 0x30, 8), b"AAAAAAAA")

    def test_lift_and_summarize_block(self):
        # pop rdi; pop r15; xor edx, edx; ret
        code = bytes.fromhex("5f415f31d2c3")
        mem = Memory()
        mem.write(0x401000, code)
        insns, stmts = lift_x86.lift_block(mem, 0x401000)
        self.assertEqual([i.op for i in insns], ["pop", "pop", "xor", "ret"])
        summary = ir.summarize_block(stmts)
        self.assertEqual(summary["terminator"], "ret")
        self.assertEqual(summary["delta_rsp"], 24)      # 2 pops + ret = +24
        self.assertIn("rdi", summary["writes"])
        self.assertIn("r15", summary["writes"])
        self.assertEqual(bv.cval(summary["writes"]["rdx"]), 0)
        self.assertIn("ret", ir.pretty(stmts))


if __name__ == "__main__":
    unittest.main()
