"""Tests for the 5-challenge dual-architecture CTF corpus (10 real Mach-O binaries:
x86-64 + ARM64): 2D ASCII Maze, CMU Bomb Phase 4 recursion, CMU Bomb Phase 5 LUT
cipher (--sym-mem), 4-round ARX cipher, and Bytecode VM — plus cross-arch
formal equivalence proofs between x86-64 and ARM64 binaries."""

import os
import platform
import subprocess
import unittest

from sledge.equiv import check_program_equiv
from sledge.loader import load
from sledge.sym import SymbolicExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CTF_BIN = os.path.join(ROOT, "challenges", "ctf_corpus", "bin")
HAVE_CTF = os.path.exists(os.path.join(CTF_BIN, "x86_64", "arx_cipher"))
HAVE_NATIVE_ARM64 = (platform.system() == "Darwin" and platform.machine() == "arm64")


def ctf_path(arch: str, name: str) -> str:
    return os.path.join(CTF_BIN, arch, name)


@unittest.skipUnless(HAVE_CTF, "CTF corpus binaries unavailable")
class DualArchCTFCorpusTest(unittest.TestCase):
    def _solve(self, arch: str, name: str, input_size: int,
               strategy: str = "dfs", sym_mem: bool = False):
        path = ctf_path(arch, name)
        img = load(path)
        res = SymbolicExecutor(
            img, input_size=input_size, strategy=strategy,
            symbolic_memory=sym_mem, max_states=5000,
        ).explore("reach", img.symbol("win"))
        self.assertTrue(res["found"], f"{arch}/{name} failed: {res}")
        self.assertTrue(res["verified"], f"{arch}/{name} unverified")
        if arch == "arm64" and HAVE_NATIVE_ARM64:
            hw = subprocess.run([path], input=res["input"], capture_output=True, timeout=5)
            self.assertEqual(hw.returncode, 0, f"{arch}/{name} native rc={hw.returncode}")
            self.assertEqual(hw.stdout.decode("latin-1"), res["concrete"]["stdout"])
        return res

    def test_arx_4round_cipher_x86_and_arm64(self):
        for arch in ("x86_64", "arm64"):
            res = self._solve(arch, "arx_cipher", 8)
            self.assertEqual(res["input"][:8], b"SLEDGE30")
            self.assertIn("FLAG{arx_4rounds_broken}", res["concrete"]["stdout"])

    def test_switch_bytecode_vm_x86_and_arm64(self):
        for arch in ("x86_64", "arm64"):
            res = self._solve(arch, "switch_vm", 8)
            self.assertEqual(res["input"][:4], b"OK30")
            self.assertIn("FLAG{vm_bytecode_owned}", res["concrete"]["stdout"])

    def test_bomb_phase4_recursion_x86_and_arm64(self):
        for arch in ("x86_64", "arm64"):
            res = self._solve(arch, "bomb_recursion", 8, strategy="bfs")
            self.assertIn("FLAG{bomb_phase4_defused}", res["concrete"]["stdout"])

    def test_maze_bfs_x86_and_arm64(self):
        for arch in ("x86_64", "arm64"):
            res = self._solve(arch, "maze_ctf", 12, strategy="bfs")
            self.assertIn("FLAG{maze_escaped}", res["concrete"]["stdout"])

    def test_bomb_phase5_lookup_table_sym_mem_x86_and_arm64(self):
        for arch in ("x86_64", "arm64"):
            res = self._solve(arch, "bomb_cipher", 8, sym_mem=True)
            self.assertIn("FLAG{bomb_phase5_defused}", res["concrete"]["stdout"])

    def test_cross_arch_formal_equivalence_on_arx_and_vm(self):
        for name in ("arx_cipher", "switch_vm"):
            res = check_program_equiv(
                load(ctf_path("x86_64", name)),
                load(ctf_path("arm64", name)),
                input_size=8,
            )
            self.assertTrue(res["equivalent"], name)
            self.assertTrue(res["proven"], name)


if __name__ == "__main__":
    unittest.main()
