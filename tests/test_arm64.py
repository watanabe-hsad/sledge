"""Tests for native AArch64 (ARM64) Mach-O loading, decoding, concrete,
symbolic, hybrid execution, and native Apple Silicon differential testing."""

import os
import platform
import random
import subprocess
import unittest

from sledge import arm64
from sledge.cpu import CPU, Memory
from sledge.hybrid import HybridEngine
from sledge.loader import load
from sledge.sym import SymbolicExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARM64_DIR = os.path.join(ROOT, "targets", "arm64", "bin")
HAVE_ARM64_TARGETS = os.path.exists(os.path.join(ARM64_DIR, "license_arm64"))
HAVE_NATIVE_ARM64 = (platform.system() == "Darwin" and platform.machine() == "arm64")


def arm64_target(name: str) -> str:
    return os.path.join(ARM64_DIR, name)


@unittest.skipUnless(HAVE_ARM64_TARGETS, "arm64 targets unavailable")
class Arm64DecoderTest(unittest.TestCase):
    def test_decode_every_instruction_in_all_arm64_targets(self):
        total = 0
        for name in ("license_arm64", "stack_arm64", "dispatch_arm64"):
            img = load(arm64_target(name))
            self.assertEqual(img.arch, "arm64")
            mem = Memory()
            for seg in img.segments:
                if seg.filesize:
                    mem.write(seg.vmaddr, img.data[seg.fileoff:seg.fileoff + seg.filesize])
            sec = img.text_section()
            for pc in range(sec.addr, sec.addr + sec.size, 4):
                insn = arm64.decode(mem, pc)
                self.assertEqual(insn.length, 4)
                total += 1
        self.assertGreater(total, 250)


@unittest.skipUnless(HAVE_ARM64_TARGETS, "arm64 targets unavailable")
class Arm64ExecutionTest(unittest.TestCase):
    def test_symbolic_cracks_arm64_license(self):
        img = load(arm64_target("license_arm64"))
        res = SymbolicExecutor(img).explore("reach", img.symbol("win"))
        self.assertTrue(res["found"])
        self.assertTrue(res["verified"])
        self.assertIn("FLAG{arm64_cracked}", res["concrete"]["stdout"])

    def test_hybrid_cracks_arm64_license(self):
        img = load(arm64_target("license_arm64"))
        res = HybridEngine(img, input_size=16, seed=3).explore(
            "reach", img.symbol("win"), fuzz_budget=64, max_rounds=6)
        self.assertTrue(res["found"])
        self.assertTrue(res["verified"])
        self.assertIn("FLAG{arm64_cracked}", res["concrete"]["stdout"])

    def test_symbolic_solves_arm64_stack_and_dispatch(self):
        for name, expected in (("stack_arm64", "FLAG{arm64_owned}"),
                               ("dispatch_arm64", "FLAG{arm64_dispatch}")):
            img = load(arm64_target(name))
            res = SymbolicExecutor(img).explore("hijack", img.symbol("win"))
            self.assertTrue(res["found"], name)
            self.assertTrue(res["verified"], name)
            self.assertEqual(res["controlled_offsets"], list(range(25, 33)), name)
            self.assertIn(expected, res["concrete"]["stdout"], name)

    @unittest.skipUnless(HAVE_NATIVE_ARM64, "native arm64 host unavailable")
    def test_native_apple_silicon_differential_and_replay(self):
        path = arm64_target("license_arm64")
        img = load(path)
        # 1) Native replay of symbolic solution on real Apple Silicon CPU
        res = SymbolicExecutor(img).explore("reach", img.symbol("win"))
        native = subprocess.run([path], input=res["input"], capture_output=True, timeout=5)
        self.assertEqual(native.returncode, 0)
        self.assertIn(b"FLAG{arm64_cracked}", native.stdout)
        # 2) Random differential testing against real Apple Silicon CPU
        rng = random.Random(42)
        for _ in range(25):
            data = bytes(rng.getrandbits(8) for _ in range(64))
            sim = CPU(img, data).run()
            hw = subprocess.run([path], input=data, capture_output=True, timeout=5)
            self.assertEqual(sim.stdout, hw.stdout)
            self.assertEqual(sim.exit_code or 0, hw.returncode & 0xFF)


if __name__ == "__main__":
    unittest.main()
