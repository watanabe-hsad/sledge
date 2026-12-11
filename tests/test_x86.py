import re
import subprocess
import unittest

from sledge import x86
from sledge.cpu import Memory
import os

from sledge.macho import MachO
from sledge.loader import load
from tests.common import HAVE_TARGETS, linux_target, target


def decode_bytes(blob: bytes, addr: int = 0x1000):
    mem = Memory()
    mem.write(addr, blob)
    return x86.decode(mem, addr)


class DecodingTest(unittest.TestCase):
    def test_known_encodings(self):
        cases = [
            (b"\x48\x89\xe5", "mov", 3),
            (b"\x55", "push", 1),
            (b"\x5d", "pop", 1),
            (b"\xc3", "ret", 1),
            (b"\x0f\x05", "syscall", 2),
            (b"\x83\xc0\x01", "add", 3),
            (b"\x81\x7d\xb8\x78\x56\x34\x12", "cmp", 7),
            (b"\x88\x14\x08", "mov", 3),          # mov [rax+rcx], dl
            (b"\x8a\x14\x08", "mov", 3),          # mov dl, [rax+rcx]
            (b"\xe8\x13\x00\x00\x00", "call", 5),
            (b"\xeb\xd9", "jmp", 2),
            (b"\x73\x1f", "jcc", 2),
            (b"\x0f\xbe\x45\xb0", "movsx", 4),
            (b"\x69\xc0\x93\x01\x00\x01", "imul", 6),
            (b"\x66\x0f\x1f\x84\x00\x00\x00\x00\x00", "nop", 9),
            (b"\x0f\x42\xc1", "cmovcc", 3),                       # cmovb eax, ecx
            (b"\xff\x15\xda\x0b\x00\x00", "call", 6),           # call qword [rip+..]
            (b"\xff\x35\xda\x0b\x00\x00", "push", 6),           # push qword [rip+..]
        ]
        for blob, op, length in cases:
            insn = decode_bytes(blob)
            self.assertEqual(insn.op, op, blob.hex())
            self.assertEqual(insn.length, length, blob.hex())

    def test_rip_relative_lea(self):
        insn = decode_bytes(b"\x48\x8d\x15\x2b\x01\x00\x00", 0x1000)
        self.assertEqual(insn.op, "lea")
        self.assertTrue(insn.src.rip)
        self.assertEqual(insn.src.disp, 0x12B)

    def test_indirect_operands_are_64_bit(self):
        call = decode_bytes(b"\xff\x15\xda\x0b\x00\x00")
        self.assertEqual(call.src.size, 8)      # long mode: no REX.W needed
        self.assertTrue(call.src.rip)
        push = decode_bytes(b"\xff\x35\xda\x0b\x00\x00")
        self.assertEqual(push.src.size, 8)

    def test_sizes(self):
        self.assertEqual(decode_bytes(b"\x89\x55\xec").size, 4)     # movl
        self.assertEqual(decode_bytes(b"\x48\x89\x7d\xf8").size, 8)  # movq
        self.assertEqual(decode_bytes(b"\x88\x14\x08").size, 1)      # movb

    def test_unsupported_is_loud(self):
        with self.assertRaises(x86.DecodeError) as ctx:
            decode_bytes(b"\x0f\x0b")                                # ud2
        self.assertEqual(ctx.exception.addr, 0x1000)
        self.assertEqual(ctx.exception.raw, b"\x0f\x0b")


@unittest.skipUnless(HAVE_TARGETS, "x86-64 target build unavailable")
class BoundaryTest(unittest.TestCase):
    def _objdump_addresses(self, path):
        tools = (["objdump"], ["llvm-objdump"], ["xcrun", "llvm-objdump"],
                 ["llvm-objdump-18"], ["llvm-objdump-17"], ["llvm-objdump-16"])
        for tool in tools:
            try:
                proc = subprocess.run(tool + ["-d", "--no-show-raw-insn", path],
                                      capture_output=True, text=True)
            except (FileNotFoundError, OSError):
                continue
            if proc.returncode != 0:
                continue
            addrs = [int(m.group(1), 16) for line in proc.stdout.splitlines()
                     for m in [re.match(r"^\s*([0-9a-f]+):\s", line)] if m]
            if addrs:
                return addrs
        self.skipTest("no Mach-O capable objdump (install llvm)")

    def test_every_instruction_boundary_matches_objdump(self):
        total = 0
        targets = ("stack_smash", "stack_smash_O1", "license", "dispatch")
        for name in targets:
            path = target(name)
            image = MachO(path)
            expected = self._objdump_addresses(path)
            self.assertGreater(len(expected), 50)
            addr_set = set(expected)
            start = image.text_section().addr
            stop = image.text_section().addr + image.text_section().size
            mem = Memory()
            for seg in image.segments:
                if seg.filesize:
                    mem.write(seg.vmaddr, image.data[seg.fileoff:seg.fileoff + seg.filesize])
            pc = start
            decoded = 0
            while pc < stop:
                insn = x86.decode(mem, pc)
                pc += insn.length
                decoded += 1
                self.assertIn(pc, addr_set | {stop}, f"{name}: bad boundary {pc:#x}")
            self.assertEqual(decoded, len(expected), name)
            total += decoded
        linux = ("pointer_call", "getit_port", "rop_only", "mul_overflow", "heap_overflow")
        for name in linux:
            path = linux_target(name)
            if not os.path.exists(path):
                continue
            image = load(path)
            expected = self._objdump_addresses(path)
            if not expected:
                continue
            addr_set = set(expected)
            sec = image.text_section()
            mem = Memory()
            for seg in image.segments:
                if seg.filesize:
                    mem.write(seg.vmaddr, image.data[seg.fileoff:seg.fileoff + seg.filesize])
            pc = sec.addr
            stop = sec.addr + sec.size
            decoded = 0
            while pc < stop:
                insn = x86.decode(mem, pc)
                pc += insn.length
                decoded += 1
                self.assertIn(pc, addr_set | {stop}, f"{name}: bad boundary {pc:#x}")
            self.assertEqual(decoded, len(expected), name)
            total += decoded
        # per-binary equality is the oracle; the total is informational
        self.assertGreater(total, 500)


if __name__ == "__main__":
    unittest.main()
