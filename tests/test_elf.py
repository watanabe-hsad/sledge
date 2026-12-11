import unittest

from sledge.loader import load
from tests.common import HAVE_LINUX_TARGETS, linux_target


@unittest.skipUnless(HAVE_LINUX_TARGETS, "linux targets unavailable")
class ELFTest(unittest.TestCase):
    def test_parse_static_executable(self):
        image = load(linux_target("pointer_call"))
        self.assertEqual(image.abi, "linux")
        self.assertEqual(image.entry, image.symbol("_start"))
        self.assertTrue(image.is_executable(image.entry))
        self.assertTrue(image.is_executable(image.symbol("win")))
        self.assertFalse(image.is_executable(0))
        sec = image.text_section()
        self.assertEqual(sec.name, ".text")
        self.assertGreater(sec.size, 64)

    def test_symbols_and_segments(self):
        image = load(linux_target("getit_port"))
        for name in ("main", "give_shell", "gets", "system", "_start"):
            self.assertIn(name, image.symbols)
        self.assertTrue(any(seg.prot & 1 for seg in image.segments))


if __name__ == "__main__":
    unittest.main()
