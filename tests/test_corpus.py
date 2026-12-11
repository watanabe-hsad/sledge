"""Vulnerability-type corpus: multiplication bounds failure, heap/object overflow."""

import unittest

from sledge.loader import load
from sledge.sym import SymbolicExecutor
from tests.common import (HAVE_LINUX_NATIVE, HAVE_LINUX_TARGETS,
                          linux_target, run_native)


@unittest.skipUnless(HAVE_LINUX_TARGETS, "linux targets unavailable")
class MulOverflowTest(unittest.TestCase):
    def test_solves_partial_overwrite(self):
        img = load(linux_target("mul_overflow"))
        res = SymbolicExecutor(img, input_size=264).explore(
            "hijack", img.symbol("win"))
        self.assertTrue(res["found"] and res["verified"])
        self.assertEqual(res["target"], img.symbol("win"))
        # the model picks n=23 -> 92 bytes, a 4-byte partial RIP overwrite
        self.assertEqual(res["controlled_offsets"], [96, 97, 98, 99])
        self.assertIn("FLAG{mul_overflow}", res["concrete"]["stdout"])

    @unittest.skipUnless(HAVE_LINUX_NATIVE, "no linux/docker native execution")
    def test_native(self):
        img = load(linux_target("mul_overflow"))
        res = SymbolicExecutor(img, input_size=264).explore(
            "hijack", img.symbol("win"))
        try:
            native = run_native(img, linux_target("mul_overflow"), res["input"])
        except (OSError, RuntimeError) as exc:
            self.skipTest(f"native run unavailable: {exc}")
        self.assertIn(b"FLAG{mul_overflow}", native.stdout)


@unittest.skipUnless(HAVE_LINUX_TARGETS, "linux targets unavailable")
class HeapOverflowTest(unittest.TestCase):
    def test_overwrites_neighbour_function_pointer(self):
        img = load(linux_target("heap_overflow"))
        res = SymbolicExecutor(img, input_size=168).explore(
            "hijack", img.symbol("win"))
        self.assertTrue(res["found"] and res["verified"])
        self.assertEqual(res["controlled_offsets"], list(range(160, 168)))
        self.assertIn("FLAG{heap_overflow}", res["concrete"]["stdout"])

    @unittest.skipUnless(HAVE_LINUX_NATIVE, "no linux/docker native execution")
    def test_native(self):
        img = load(linux_target("heap_overflow"))
        res = SymbolicExecutor(img, input_size=168).explore(
            "hijack", img.symbol("win"))
        try:
            native = run_native(img, linux_target("heap_overflow"), res["input"])
        except (OSError, RuntimeError) as exc:
            self.skipTest(f"native run unavailable: {exc}")
        self.assertIn(b"FLAG{heap_overflow}", native.stdout)


if __name__ == "__main__":
    unittest.main()
