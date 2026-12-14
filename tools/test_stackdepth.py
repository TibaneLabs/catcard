#!/usr/bin/env python3
"""Exercise tools/stackdepth.py on synthetic llvm-objdump output."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).with_name("stackdepth.py")
DISASSEMBLY = """\
08000100 <menu>:
 8000100:       push    {r7, lr}
 8000102:       bl      0x8000200 <<store::Volume<dev::Card> as io::Write>::flush> @ imm = #0xfa
 8000106:       bl      0x8000300 <other>
08000200 <<store::Volume<dev::Card> as io::Write>::flush>:
 8000200:       sub.w   sp, sp, #0x200
 8000204:       b       0x8000208 <<store::Volume<dev::Card> as io::Write>::flush+0x8>
 8000208:       b.w     0x8000402 <save::<store::Chunk<u8, 64>>+0x2> @ imm = #0x1f6
08000300 <other>:
 8000300:       sub     sp, #128
 8000302:       bl      0x8000500 <save::<store::Chunk<u8, 64>>>
08000400 <save::<store::Chunk<u8, 64>>>:
 8000400:       sub     sp, #384
08000500 <save::<store::Chunk<u8, 64>>>:
 8000500:       sub     sp, #64
"""


class StackDepth(unittest.TestCase):
    def report(self, root="menu", *filters, exclude=""):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fw.dis"
            path.write_text(DISASSEMBLY)
            return subprocess.check_output(
                [sys.executable, TOOL, path, root, *filters],
                env=dict(os.environ, EXCLUDE=exclude),
                text=True,
            )

    def test_nested_trait_name_and_offset_branch_keep_the_full_path(self):
        report = self.report("menu", "::flush")
        self.assertIn("total 904 bytes", report)
        self.assertIn("<store::Volume<dev::Card> as io::Write>::flush", report)
        self.assertIn("save::<store::Chunk<u8, 64>>", report)

    def test_identical_demangled_labels_have_distinct_frames(self):
        self.assertIn("total 192 bytes", self.report("other"))

    def test_generic_root_with_a_comma_chooses_the_deepest_copy(self):
        report = self.report("save::<store::Chunk<u8, 64>>")
        self.assertIn("total 384 bytes", report)
        self.assertEqual(report.count("ROOT "), 1)

    def test_comma_separated_root_prefixes_still_work(self):
        report = self.report("men,oth")
        self.assertIn("ROOT menu  total 904 bytes", report)
        self.assertIn("ROOT other  total 192 bytes", report)

    def test_excluding_a_method_matches_the_suffix_after_angle_brackets(self):
        self.assertIn("total 200 bytes", self.report(exclude="::flush"))
        self.assertEqual(self.report("menu", "::flush", exclude="::flush"), "menu no path\n")


if __name__ == "__main__":
    unittest.main()
