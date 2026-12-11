import unittest

from sledge.macho import MachO
from tests.common import HAVE_TARGETS, target


@unittest.skipUnless(HAVE_TARGETS, "x86-64 target build unavailable")
class MachOTest(unittest.TestCase):
    def test_header_layout(self):
        image = MachO(target("stack_smash"))
        names = [seg.name for seg in image.segments]
        self.assertIn("__TEXT", names)
        self.assertEqual(image.entry, image.symbol("__start"))
        self.assertTrue(image.is_executable(image.entry))
        self.assertTrue(image.is_executable(image.symbol("win")))
        self.assertFalse(image.is_executable(0))
        self.assertFalse(image.is_executable(0x7FF000000000))

    def test_text_section(self):
        image = MachO(target("stack_smash"))
        sec = image.text_section()
        self.assertEqual(sec.name, "__text")
        self.assertEqual(sec.segname, "__TEXT")
        self.assertGreater(sec.size, 100)

    def test_symbol_resolution_tolerates_underscores(self):
        image = MachO(target("stack_smash"))
        self.assertEqual(image.symbol("win"), image.symbol("_win"))


if __name__ == "__main__":
    unittest.main()
