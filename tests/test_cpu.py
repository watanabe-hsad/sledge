import random
import subprocess
import unittest

from sledge.cpu import CPU, Memory
from sledge.macho import MachO
from tests.common import HAVE_NATIVE, HAVE_TARGETS, target


@unittest.skipUnless(HAVE_TARGETS, "x86-64 target build unavailable")
class ConcreteCPUTest(unittest.TestCase):
    def test_crafted_hijack_executes_win(self):
        image = MachO(target("stack_smash"))
        win = image.symbol("win")
        data = bytearray(64)
        data[0] = 32
        data[25:33] = win.to_bytes(8, "little")
        res = CPU(image, bytes(data)).run()
        self.assertEqual(res.status, "exit")
        self.assertIn(b"FLAG{x64_owned}", res.stdout)

    def test_memory_is_byte_addressable(self):
        mem = Memory()
        mem.write_int(0x2000, 4, 0x11223344)
        self.assertEqual(mem.rb(0x2000), 0x44)
        self.assertEqual(mem.read_int(0x2000, 4), 0x11223344)
        mem.wb(0x2001, 0xAA)
        self.assertEqual(mem.read_int(0x2000, 4), 0x1122AA44)

    @unittest.skipUnless(HAVE_NATIVE, "native x86-64 execution unavailable")
    def test_differential_against_real_cpu(self):
        image = MachO(target("stack_smash"))
        rng = random.Random(99)
        for _ in range(40):
            data = bytes(rng.getrandbits(8) for _ in range(64))
            ours = CPU(image, data).run()
            native = subprocess.run(["arch", "-x86_64", target("stack_smash")],
                                    input=data, capture_output=True, timeout=10)
            self.assertEqual(ours.stdout, native.stdout, data.hex())
            self.assertEqual(ours.status == "crash", native.returncode < 0, data.hex())
            if native.returncode >= 0:
                self.assertEqual(ours.exit_code or 0, native.returncode & 0xFF)


if __name__ == "__main__":
    unittest.main()


class StubImage:
    def __init__(self, entry=0x1000):
        self.entry = entry
        self.segments = []
        self.data = b""

    def is_executable(self, addr):
        return 0x1000 <= addr < 0x2000


class SnippetTest(unittest.TestCase):
    def run_code(self, code: bytes, max_steps=40):
        cpu = CPU(StubImage(), max_steps=max_steps)
        cpu.mem.write(0x1000, code)
        res = cpu.run()
        return cpu, res

    def test_cmovb_uses_carry(self):
        code = bytes.fromhex(
            "b801000000"    # mov eax, 1
            "b902000000"    # mov ecx, 2
            "39c8"          # cmp eax, ecx    (CF=1)
            "0f42c1"        # cmovb eax, ecx
            "89c6"          # mov esi, eax
            "bf00000000"    # mov edi, 0
            "b801000002"    # mov eax, 0x2000001
            "0f05"          # syscall (exit)
        )
        cpu, res = self.run_code(code)
        self.assertEqual(res.status, "exit")
        self.assertEqual(cpu.regs[6], 2)

    def test_signed_flags(self):
        code = bytes.fromhex(
            "b8ffffffff"    # mov eax, -1
            "83f801"        # cmp eax, 1
            "bf00000000"    # mov edi, 0
            "b801000002"    # mov eax, 0x2000001
            "0f05"
        )
        cpu, res = self.run_code(code)
        self.assertEqual(res.status, "exit")
        self.assertTrue(cpu.flags & 0x80)      # SF
        self.assertFalse(cpu.flags & 0x800)    # OF
        self.assertFalse(cpu.flags & 0x1)      # CF (unsigned -1 > 1)
