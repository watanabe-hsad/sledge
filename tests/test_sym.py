import subprocess
import unittest

from sledge.macho import MachO
from sledge.sym import SymbolicExecutor
from tests.common import HAVE_NATIVE, HAVE_TARGETS, target


@unittest.skipUnless(HAVE_TARGETS, "x86-64 target build unavailable")
class StackSmashTest(unittest.TestCase):
    def test_finds_and_verifies_rip_control(self):
        image = MachO(target("stack_smash"))
        win = image.symbol("win")
        res = SymbolicExecutor(image).explore("hijack", win)
        self.assertTrue(res["found"])
        self.assertTrue(res["verified"])
        self.assertEqual(res["target"], win)
        self.assertEqual(res["controlled_offsets"], list(range(25, 33)))
        self.assertEqual(len(res["input"]), 64)
        self.assertIn("FLAG{x64_owned}", res["concrete"]["stdout"])
        self.assertEqual(res["concrete"]["status"], "exit")

    def test_input_length_byte_is_selected(self):
        image = MachO(target("stack_smash"))
        res = SymbolicExecutor(image).explore("hijack", image.symbol("win"))
        self.assertGreaterEqual(res["input"][0] & 63, 32)

    @unittest.skipUnless(HAVE_NATIVE, "native x86-64 execution unavailable")
    def test_real_binary_prints_flag_with_found_input(self):
        image = MachO(target("stack_smash"))
        res = SymbolicExecutor(image).explore("hijack", image.symbol("win"))
        native = subprocess.run(["arch", "-x86_64", target("stack_smash")],
                                input=res["input"], capture_output=True, timeout=10)
        self.assertEqual(native.returncode, 0)
        self.assertIn(b"FLAG{x64_owned}", native.stdout)


@unittest.skipUnless(HAVE_TARGETS, "x86-64 target build unavailable")
class LicenseTest(unittest.TestCase):
    def test_recovers_key_and_verifies(self):
        image = MachO(target("license"))
        res = SymbolicExecutor(image).explore("reach", image.symbol("win"))
        self.assertTrue(res["found"])
        self.assertTrue(res["verified"])
        key = int.from_bytes(res["input"][:4], "little")
        h = ((key ^ 0xDEADBEEF) * 0x01000193) & 0xFFFFFFFF
        h ^= 0x5A5A5A5A
        self.assertEqual(h, 0x12345678)
        self.assertIn("FLAG{x64_cracked}", res["concrete"]["stdout"])

    @unittest.skipUnless(HAVE_NATIVE, "native x86-64 execution unavailable")
    def test_real_binary_accepts_key(self):
        image = MachO(target("license"))
        res = SymbolicExecutor(image).explore("reach", image.symbol("win"))
        native = subprocess.run(["arch", "-x86_64", target("license")],
                                input=res["input"], capture_output=True, timeout=10)
        self.assertIn(b"FLAG{x64_cracked}", native.stdout)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(HAVE_TARGETS, "x86-64 target build unavailable")
class DispatchTest(unittest.TestCase):
    def test_function_pointer_overwrite(self):
        image = MachO(target("dispatch"))
        win = image.symbol("win")
        res = SymbolicExecutor(image).explore("hijack", win)
        self.assertTrue(res["found"] and res["verified"])
        self.assertEqual(res["target"], win)
        self.assertEqual(res["controlled_offsets"], list(range(33, 41)))
        self.assertIn("FLAG{x64_dispatch}", res["concrete"]["stdout"])

    @unittest.skipUnless(HAVE_NATIVE, "native x86-64 execution unavailable")
    def test_native_dispatch(self):
        image = MachO(target("dispatch"))
        res = SymbolicExecutor(image).explore("hijack", image.symbol("win"))
        native = subprocess.run(["arch", "-x86_64", target("dispatch")],
                                input=res["input"], capture_output=True, timeout=10)
        self.assertIn(b"FLAG{x64_dispatch}", native.stdout)


@unittest.skipUnless(HAVE_TARGETS, "x86-64 target build unavailable")
class OptimizedBuildTest(unittest.TestCase):
    def test_partial_overwrite_at_o1(self):
        image = MachO(target("stack_smash_O1"))
        win = image.symbol("win")
        res = SymbolicExecutor(image).explore("hijack", win)
        self.assertTrue(res["found"] and res["verified"])
        self.assertEqual(res["target"], win)
        # -O1 moved the frame: 40 bytes to the saved RIP, only 2 need changing
        self.assertEqual(res["controlled_offsets"], [41, 42])

    @unittest.skipUnless(HAVE_NATIVE, "native x86-64 execution unavailable")
    def test_native_o1(self):
        image = MachO(target("stack_smash_O1"))
        res = SymbolicExecutor(image).explore("hijack", image.symbol("win"))
        native = subprocess.run(["arch", "-x86_64", target("stack_smash_O1")],
                                input=res["input"], capture_output=True, timeout=10)
        self.assertIn(b"FLAG{x64_owned}", native.stdout)
