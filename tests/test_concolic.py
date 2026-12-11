"""Symbolic addresses: the fork engine refuses, concolic solves; real CTF port."""

import unittest

from sledge import bv
from sledge.cpu import CPU
from sledge.loader import load
from sledge.sym import SymbolicExecutor
from tests.common import (HAVE_LINUX_NATIVE, HAVE_LINUX_TARGETS,
                          linux_target, run_native)


@unittest.skipUnless(HAVE_LINUX_TARGETS, "linux targets unavailable")
class PointerCallTest(unittest.TestCase):
    """call *(payload + off): the load address is symbolic."""

    def image(self):
        img = load(linux_target("pointer_call"))
        return img, img.symbol("win")

    def test_fork_engine_cannot_execute_it(self):
        img, win = self.image()
        res = SymbolicExecutor(img, input_size=72).explore("hijack", win)
        self.assertFalse(res["found"])
        self.assertGreaterEqual(res["stats"]["unsupported"], 1)

    def test_concolic_concretises_and_solves(self):
        img, win = self.image()
        res = SymbolicExecutor(img, input_size=72).explore_concolic(
            "hijack", win, input_size=72)
        self.assertTrue(res["found"])
        self.assertTrue(res["verified"])
        self.assertEqual(res["target"], win)
        self.assertEqual(res["controlled_offsets"], list(range(8, 16)))
        self.assertIn("FLAG{symaddr}", res["concrete"]["stdout"])
        # the concretisation is sound: same input on the concrete interpreter
        self.assertIn(b"FLAG{symaddr}", CPU(img, res["input"]).run().stdout)

    @unittest.skipUnless(HAVE_LINUX_NATIVE, "no linux/docker native execution")
    def test_native_replay(self):
        img, win = self.image()
        res = SymbolicExecutor(img, input_size=72).explore_concolic(
            "hijack", win, input_size=72)
        try:
            native = run_native(img, linux_target("pointer_call"), res["input"])
        except (OSError, RuntimeError) as exc:
            self.skipTest(f"native run unavailable: {exc}")
        self.assertIn(b"FLAG{symaddr}", native.stdout)


@unittest.skipUnless(HAVE_LINUX_TARGETS, "linux targets unavailable")
class GetItCTFTest(unittest.TestCase):
    """CSAW 2018 Quals 'get_it': 32-byte gets() buffer, target give_shell()."""

    def solve(self):
        img = load(linux_target("getit_port"))
        res = SymbolicExecutor(img, input_size=64).explore_concolic(
            "hijack", img.symbol("give_shell"), input_size=64)
        return img, res

    def test_solves_the_challenge(self):
        img, res = self.solve()
        self.assertTrue(res["found"])
        self.assertTrue(res["verified"])
        self.assertEqual(res["target"], img.symbol("give_shell"))
        self.assertEqual(res["controlled_offsets"], list(range(40, 48)))
        self.assertEqual(res["concrete"]["status"], "execve")

    @unittest.skipUnless(HAVE_LINUX_NATIVE, "no linux/docker native execution")
    def test_native_shell(self):
        img, res = self.solve()
        # gets() stops at a newline; the rest is fed to the spawned shell
        data = res["input"] + b"\necho PWNED\n"
        try:
            native = run_native(img, linux_target("getit_port"), data)
        except (OSError, RuntimeError) as exc:
            self.skipTest(f"native run unavailable: {exc}")
        self.assertIn(b"PWNED", native.stdout)


if __name__ == "__main__":
    unittest.main()
