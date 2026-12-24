"""Rerun of comparability55/comparability55.py from the pinned commits (Codex messages 48 and 49).

Run from analyses/claude_validation/article3:

    python -X utf8 -B -m unittest tests.test_comparability55 -v

The program extracts the four pinned commits of main with ``git archive`` into a temporary
directory, runs the frozen rules of Codex there in a separate interpreter and writes
comparability55.json and COMPARABILITY55.md.  The test reruns it into a temporary directory and
requires both files to be byte-identical with the stored ones.  It is skipped with a message when git
cannot read this checkout (on exFAT set safe.directory through GIT_CONFIG_COUNT/KEY/VALUE) or when a
pinned commit is absent.  A skip is not a pass.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ARTICLE3 = Path(__file__).resolve().parents[1]
DIR = ARTICLE3 / "comparability55"
PROGRAM = DIR / "comparability55.py"
PINNED = ("2a4954253b626781fc5e838c76d21ea71cb37559", "c10df67bf2bcf4063059d49aec16ecaf7311891f",
          "d9736f72df9ac1ace61f845d9a7a78ab9b38c332", "2f19ce877838803f57a883fe0011fdb805460e1b")


def repository(commits):
    """Top of this checkout if git can read it and holds every pinned commit, else (None, reason)."""
    try:
        top = subprocess.run(["git", "-C", str(ARTICLE3), "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, "git is not available: %s" % exc
    if top.returncode != 0:
        return None, "git cannot read this checkout: " + top.stderr.strip()[:300]
    root = top.stdout.strip()
    missing = [c for c in commits
               if subprocess.run(["git", "-C", root, "cat-file", "-e", c + "^{commit}"],
                                 capture_output=True, timeout=120).returncode != 0]
    if missing:
        return None, "pinned commits are absent: " + ", ".join(missing)
    return root, None


class Stored(unittest.TestCase):
    def test_stored_files_are_consistent(self):
        data = json.loads((DIR / "comparability55.json").read_text(encoding="utf-8"))
        amend = hashlib.sha256((DIR / "PERIODIC_AMEND.md").read_bytes()).hexdigest()
        self.assertIn(amend, json.dumps(data, ensure_ascii=False))
        periodic = hashlib.sha256((DIR / "PERIODIC.md").read_bytes()).hexdigest()
        self.assertEqual(periodic, "52db985e37ff8c75b790ea498e0cd5cbc97f2bb3e8a0af22a4ec65abf503caf2")
        for name in ("comparability55.json", "COMPARABILITY55.md", "NOTES.md", "PERIODIC_AMEND.md",
                     "comparability55.py"):
            text = (DIR / name).read_text(encoding="utf-8")
            self.assertNotIn("F:/", text, name)
            self.assertNotIn("claude-checks", text, name)

    def test_notes_list_the_current_sums(self):
        notes = (DIR / "NOTES.md").read_text(encoding="utf-8")
        for name in ("PERIODIC.md", "PERIODIC_AMEND.md", "driver55.py", "comparability55.py",
                     "comparability55.json", "COMPARABILITY55.md"):
            digest = hashlib.sha256((DIR / name).read_bytes()).hexdigest()
            self.assertIn("%s  %s" % (digest, name), notes, name)


class Rerun(unittest.TestCase):
    def test_rerun_from_pinned_commits_is_byte_identical(self):
        root, reason = repository(PINNED)
        if root is None:
            self.skipTest(reason)
        with tempfile.TemporaryDirectory() as tmp:
            run = subprocess.run([sys.executable, "-I", "-X", "utf8", "-B", str(PROGRAM), "--from-git", root,
                                  "--out", tmp], cwd=tmp, capture_output=True, timeout=1800)
            self.assertEqual(run.returncode, 0, run.stderr.decode("utf-8", "replace")[-2000:])
            for name in ("comparability55.json", "COMPARABILITY55.md"):
                self.assertEqual((Path(tmp) / name).read_bytes(), (DIR / name).read_bytes(), name)


if __name__ == "__main__":
    unittest.main()
