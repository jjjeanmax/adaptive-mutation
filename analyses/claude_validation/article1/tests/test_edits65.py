"""Runs article1/edits65 (Codex message 65): the unit tests of links65.py and, when the manuscripts are given, the
check of the links of both v0.18 editions against links65.json.

Run from analyses/claude_validation/article1:

    python -X utf8 -B -m unittest tests.test_edits65 -v

The manuscripts are not in this repository.  The check on them runs only when A1_ROOT, A1_FULL_PDF, A1_SFEDU_PDF and
A1_REPO name the two PDF files and a git repository (see edits65/EDITS65.md); otherwise it is skipped with a
message.  PyMuPDF is needed only for that check.
"""
from pathlib import Path
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
E = Path(__file__).resolve().parents[1] / "edits65"


class Edits65(unittest.TestCase):
    def test_links65(self):
        r = subprocess.run([sys.executable, "-X", "utf8", "-B", "-m", "unittest", "test_links65", "-v"],
                           capture_output=True, timeout=3600, cwd=str(E))
        out = (r.stdout + r.stderr).decode("utf-8", "replace")
        self.assertEqual(r.returncode, 0, out[-3000:])
        self.assertIn("Ran 13 tests", out)


if __name__ == "__main__":
    unittest.main()
