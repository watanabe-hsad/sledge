"""Tests for CoverageFuzzer and Driller-style HybridEngine."""

import os
import struct
import tempfile
import unittest

from sledge.elf import ELF
from sledge.hybrid import CoverageFuzzer, HybridEngine
from sledge.macho import MachO
from tests.common import HAVE_TARGETS, target
from tests.test_dynamic_heap import build_dynamic_pie_elf, call_got


class HybridEngineTest(unittest.TestCase):
    @unittest.skipUnless(HAVE_TARGETS, "x86-64 Mach-O targets unavailable")
    def test_hybrid_cracks_license_hash(self):
        # Random fuzzing gets 0/20,000 on license; Hybrid drills the hash check immediately.
        img = MachO(target("license"))
        hyb = HybridEngine(img, input_size=16, seed=7)
        res = hyb.explore("reach", img.symbol("win"), fuzz_budget=64, max_rounds=6)
        self.assertTrue(res["found"])
        self.assertTrue(res["verified"])
        self.assertIn("FLAG{x64_cracked}", res["concrete"]["stdout"])
        self.assertGreaterEqual(res["stats"]["concolic_runs"], 1)

    def test_hybrid_solves_multistage_magic_to_heap_bug(self):
        # Stage 1: in[0] == 'S' (fuzzer or concolic)
        # Stage 2: *(u32 *)(in+1) == 0xCAFEBABE (32-bit magic check -> concolic drills it)
        # Stage 3: triggers heap UAF write on a malloc'd chunk
        c = bytearray()
        pc = 0x1000
        def emit(b: bytes):
            nonlocal pc
            c.extend(b)
            pc += len(b)

        emit(b"\x48\x83\xec\x20")               # sub rsp, 0x20
        emit(b"\x31\xff")                       # xor edi, edi
        emit(b"\x48\x89\xe6")                   # mov rsi, rsp
        emit(b"\xba\x08\x00\x00\x00")           # mov edx, 8
        emit(call_got(pc, 2))                   # read(0, rsp, 8)
        emit(b"\x80\x3c\x24\x53")               # cmp byte [rsp], 'S'
        emit(b"\x75\x26")                       # jne exit
        emit(b"\x81\x7c\x24\x01\xbe\xba\xfe\xca")  # cmp dword [rsp+1], 0xcafebabe (8)
        emit(b"\x75\x1c")                       # jne exit (2)
        emit(b"\xbf\x10\x00\x00\x00")           # mov edi, 16 (5)
        emit(call_got(pc, 0))                   # malloc (6)
        emit(b"\x48\x89\xc3")                   # mov rbx, rax (3)
        emit(b"\x48\x89\xdf")                   # mov rdi, rbx (3)
        emit(call_got(pc, 1))                   # free (6)
        emit(b"\xc6\x03\x01")                   # mov byte [rbx], 1 -> UAF! (3)
        emit(b"\x31\xff")                       # xor edi, edi (2)
        emit(call_got(pc, 3))                   # exit (6)
        # Patch exact relative jumps cleanly
        # exit_pc is at len(c) - 8
        exit_off = len(c) - 8
        # Locate the two `jne` instructions
        jne1 = c.index(b"\x75\x26")
        c[jne1 + 1] = exit_off - (jne1 + 2)
        jne2 = c.index(b"\x75\x1c")
        c[jne2 + 1] = exit_off - (jne2 + 2)

        raw = build_dynamic_pie_elf(bytes(c), ["malloc", "free", "read", "exit"])
        with tempfile.NamedTemporaryFile(suffix=".elf", delete=False) as tf:
            tf.write(raw)
            path = tf.name
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        img = ELF(path)

        hyb = HybridEngine(img, input_size=8, seed=1)
        res = hyb.explore("bug", fuzz_budget=60, max_rounds=6)
        self.assertTrue(res["found"])
        self.assertTrue(res["verified"])
        self.assertEqual(res["bug"]["kind"], "heap_uaf_write")
        self.assertEqual(res["input"][0], ord("S"))
        self.assertEqual(struct.unpack("<I", res["input"][1:5])[0], 0xCAFEBABE)

    def test_coverage_fuzzer_discovers_edges_and_cmp_tokens(self):
        # Simple 2-branch program where CMP-token feedback helps guided fuzzing reach exit(0)
        c = bytearray()
        pc = 0x1000
        def emit(b: bytes):
            nonlocal pc
            c.extend(b)
            pc += len(b)

        emit(b"\x48\x83\xec\x10")               # sub rsp, 0x10
        emit(b"\x31\xff")                       # xor edi, edi
        emit(b"\x48\x89\xe6")                   # mov rsi, rsp
        emit(b"\xba\x04\x00\x00\x00")           # mov edx, 4
        emit(call_got(pc, 0))                   # read
        emit(b"\x81\x3c\x24\x41\x42\x43\x44")   # cmp dword [rsp], 0x44434241 ("ABCD")
        emit(b"\x75\x06")                       # jne +6
        emit(b"\xbf\x2a\x00\x00\x00")           # mov edi, 42 (5) -> target!
        emit(b"\x90")                           # nop (1)
        emit(call_got(pc, 1))                   # exit

        target_vaddr = 0x555555554000 + 0x1000 + len(c) - 12
        raw = build_dynamic_pie_elf(bytes(c), ["read", "exit"])
        with tempfile.NamedTemporaryFile(suffix=".elf", delete=False) as tf:
            tf.write(raw)
            path = tf.name
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        img = ELF(path)

        fuzzer = CoverageFuzzer(img, input_size=4, seed=42)
        res = fuzzer.run("reach", target_vaddr, trials=300)
        self.assertTrue(res["found"])
        self.assertEqual(res["input"], b"ABCD")
        self.assertGreater(res["stats"]["dict_tokens"], 0)


if __name__ == "__main__":
    unittest.main()
