"""Rerun of outcomes_series/ (table of actual outcomes by series, Codex message 49).

Run from analyses/claude_validation/article3:

    python -X utf8 -B -m unittest tests.test_outcomes_series -v

make_tables.py --from-git extracts the five pinned commits of main with ``git archive``, runs
outcomes_series.py in a separate interpreter, checks the stored output of outcome79.py
(out/outcome79_run.json, produced once by the code of Codex) and renders the document.  The test
requires the JSON, the document and out/tables.md to be byte-identical with the stored files.  It is
skipped with a message when git cannot read this checkout or a pinned commit is absent.  A skip is not
a pass.
"""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ARTICLE3 = Path(__file__).resolve().parents[1]
DIR = ARTICLE3 / "outcomes_series"
PINNED = ("9c0c1095e38d61509316ee2c8d6030cd0f97a736", "9dfeb3ffc0dfb52dc7db83e7ee6b6d572902b371",
          "4e40c502ec56343fe467091375bc81559c66f1a1", "768ff1226cb92065220ffea2a5f386563fd8a960",
          "a94a90d2313c2aac89e9165872825f6b5a358158")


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


def run(args, cwd):
    return subprocess.run([sys.executable, "-I", "-X", "utf8", "-B"] + args, cwd=str(cwd),
                          capture_output=True, timeout=1800)


class Stored(unittest.TestCase):
    def test_document_and_tables_are_rendered_from_the_stored_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run(["make_tables.py", "--json", "outcomes_series.json", "--out", str(Path(tmp) / "tables.md")], DIR)
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
            self.assertEqual((Path(tmp) / "tables.md").read_bytes(), (DIR / "out" / "tables.md").read_bytes())
            r = run(["make_tables.py", "--json", "outcomes_series.json", "--document", "out/part_head.md",
                     "out/part_tail.md", "--out", str(Path(tmp) / "doc.md")], DIR)
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
            self.assertEqual((Path(tmp) / "doc.md").read_bytes(), (DIR / "OUTCOMES_SERIES.md").read_bytes())

    def test_key_counts_of_the_message(self):
        data = json.loads((DIR / "outcomes_series.json").read_text(encoding="utf-8"))
        s = data["summary"]
        self.assertEqual(s["pairs"], 33)
        self.assertEqual(s["pairs_rule_inputs_not_all_equal"], 0)
        self.assertEqual(s["pairs_records_count_ne_rule_count"], 0)
        self.assertEqual((s["proposal_ne_admitted_three_series"], s["tasks_three_series"]), (0, 4160))
        self.assertEqual(s["proposal_ne_admitted_reservation"], 0)
        self.assertEqual(s["extra_blocked_4steps"], 328)
        self.assertEqual(s["extra_blocked_two_parts_open"], s["extra_blocked_4steps"])
        self.assertEqual(s["favourable_blocks_4steps"], 312)
        self.assertEqual(s["favourable4_extra_two_parts_open"], s["favourable_blocks_4steps"])
        self.assertEqual((s["pairs_favourable4_differ_determined3"], s["pairs_favourable4_differ_blocks"]), (0, 508))
        self.assertEqual((s["outside_horizon_total"], s["unfinished_with_a0"]), (434, 0))
        text = json.dumps(data, ensure_ascii=False)
        self.assertNotIn("F:/", text)
        doc = (DIR / "OUTCOMES_SERIES.md").read_text(encoding="utf-8")
        self.assertNotIn("claude-checks", doc)
        self.assertIsNone(re.search(r"\{\{[^{}]+\}\}", doc), "unresolved placeholder in the document")


class Rerun(unittest.TestCase):
    def test_rerun_from_pinned_commits_is_byte_identical(self):
        root, reason = repository(PINNED)
        if root is None:
            self.skipTest(reason)
        with tempfile.TemporaryDirectory() as tmp:
            r = run(["make_tables.py", "--from-git", root, "--safe-directory", "--outcome79", "out/outcome79_run.json",
                     "--json-out", str(Path(tmp) / "outcomes_series.json"), "--document", "out/part_head.md",
                     "out/part_tail.md", "--out", str(Path(tmp) / "OUTCOMES_SERIES.md")], DIR)
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
            for name in ("outcomes_series.json", "OUTCOMES_SERIES.md"):
                self.assertEqual((Path(tmp) / name).read_bytes(), (DIR / name).read_bytes(), name)


if __name__ == "__main__":
    unittest.main()
