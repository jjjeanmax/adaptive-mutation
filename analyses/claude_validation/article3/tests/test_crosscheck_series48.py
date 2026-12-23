"""Blind recount of ledger48 and disagreement48 (crosscheck/series48_blind.py).

The program was written by a second reviewer from the observed files only, before he
opened the documents of Codex (notes of the reviewer X48, 23 December 2026), and is kept
byte-identical.  Evidence kind: recount of old journals.

The series are found through common/paths.py (CV_MAIN_ROOT or this repository); when they
are absent every test is skipped with a message, and a skip is not a pass.
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path

sys.dont_write_bytecode = True
ARTICLE = Path(__file__).resolve().parents[1]
ROOT = ARTICLE.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common import paths  # noqa: E402

PROGRAM = ARTICLE / "crosscheck" / "series48_blind.py"
STORED = ARTICLE / "crosscheck" / "series48_blind.json"
PROGRAM_SHA256 = "44e5ece6bb1796d880ed3d09c2f7d06d586979a2736cc5d7c22a0a630bebed81"
SERIES = ("ledger48", "disagreement48")


def closed_loop():
    found = [paths.closed_loop_series(name) for name in SERIES]
    if any(f is None for f in found):
        return None
    return found[0].parent


def run(base: Path, out: Path):
    return subprocess.run([sys.executable, "-B", "-X", "utf8", str(PROGRAM), str(base), "--out", str(out)],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)


class BlindRecountTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = closed_loop()
        if cls.base is None:
            raise unittest.SkipTest("series ledger48 and disagreement48 are not available: set CV_MAIN_ROOT "
                                    "to a checkout of main at c10df67 or later (a skip is not a pass)")

    def test_program_is_the_frozen_blind_version(self):
        self.assertEqual(sha256(PROGRAM.read_bytes()).hexdigest(), PROGRAM_SHA256)

    def test_fresh_recount_equals_the_stored_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "fresh.json"
            done = run(self.base, out)
            self.assertEqual(done.returncode, 0, done.stderr[-2000:])
            self.assertEqual(out.read_bytes(), STORED.read_bytes())

    def test_headline_numbers(self):
        data = json.loads(STORED.read_text(encoding="utf-8"))
        self.assertEqual(data["problems"], [])
        self.assertEqual(set(data), {"ledger48", "disagreement48", "problems"})

    def test_altered_copy_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "closed_loop"
            for name in SERIES:
                shutil.copytree(self.base / name / "observed", base / name / "observed")
            calls = base / "disagreement48" / "observed" / "calls.jsonl"
            raw = bytearray(calls.read_bytes())
            position = raw.index(b'"sent":') + len(b'"sent":')
            while not chr(raw[position]).isdigit():
                position += 1
            position += 3                        # one digit inside the first sending time
            raw[position] = ord("0") + (raw[position] - ord("0") + 1) % 10
            calls.write_bytes(bytes(raw))
            done = run(base, Path(tmp) / "altered.json")
            self.assertEqual(done.returncode, 1)
            self.assertIn("sha256 of calls.jsonl differs from index.json", done.stderr)


if __name__ == "__main__":
    unittest.main()
