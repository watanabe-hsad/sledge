import unittest

from sledge.loader import load
from sledge.rop import find_gadgets, synthesize_execve
from tests.common import (HAVE_LINUX_NATIVE, HAVE_LINUX_TARGETS,
                          linux_target, run_native)


@unittest.skipUnless(HAVE_LINUX_TARGETS, "linux targets unavailable")
class RopTest(unittest.TestCase):
    def image(self):
        return load(linux_target("rop_only"))

    def test_gadget_discovery(self):
        img = self.image()
        gadgets = find_gadgets(img)
        for name in ("pop_rdi", "pop_rsi", "pop_rdx", "pop_rax", "syscall"):
            self.assertTrue(gadgets.get(name), name)
        self.assertEqual(gadgets["pop_rdi"][0], img.symbol("g_pop_rdi"))

    def test_synthesizes_execve(self):
        img = self.image()
        res = synthesize_execve(img, input_size=512)
        self.assertTrue(res["found"])
        self.assertTrue(res["verified"])
        self.assertEqual(res["offset"], 72)
        self.assertEqual(res["chain"][0], img.symbol("g_pop_rdi"))
        self.assertEqual(res["chain"][1], img.symbol("g_binsh"))
        self.assertEqual(res["chain"][3], img.symbol("g_argv"))
        self.assertEqual(res["chain"][7], 59)
        self.assertEqual(res["chain"][8], img.symbol("g_syscall"))
        self.assertEqual(len(res["payload"]), 512)
        self.assertEqual(res["concrete"]["status"], "execve")

    @unittest.skipUnless(HAVE_LINUX_NATIVE, "no linux/docker native execution")
    def test_native_shell(self):
        img = self.image()
        res = synthesize_execve(img, input_size=512)
        data = res["payload"] + b"\necho PWNED\n"
        try:
            native = run_native(img, linux_target("rop_only"), data, timeout=30)
        except (OSError, RuntimeError) as exc:
            self.skipTest(f"native run unavailable: {exc}")
        self.assertIn(b"PWNED", native.stdout)


if __name__ == "__main__":
    unittest.main()
