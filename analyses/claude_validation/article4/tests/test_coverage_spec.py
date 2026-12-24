"""Rerun of coverage_spec/ (coverage specification of article 4 and readiness of stand 3.3, Codex messages 48 and 49).

Run from analyses/claude_validation/article4:

    python -X utf8 -B -m unittest tests.test_coverage_spec -v

coverage4_retro.py and readiness33.py extract their pinned commits with ``git archive`` into a
temporary directory and read the archives as data; prog/units_needed.py and acceptance_power.py are
computational models and read no data.  Every rerun must give byte-identical JSON.  The rerun of
acceptance_power.py takes about half a minute and runs only when CV_SLOW=1.  Reruns that need git are
skipped with a message when git cannot read this checkout (on exFAT set safe.directory through
GIT_CONFIG_COUNT/KEY/VALUE) or a pinned commit is absent.  A skip is not a pass.
"""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ARTICLE4 = Path(__file__).resolve().parents[1]
DIR = ARTICLE4 / "coverage_spec"
PINNED = ("4a16641f3692aac334e612da0b4552c394bad690", "c75cb8d25f8758716376cc8af29467f371db348b",
          "ef1fc85b365710eb39a2e8fa834b7a34492de880")


def repository(commits):
    """Top of this checkout if git can read it and holds every pinned commit, else (None, reason)."""
    try:
        top = subprocess.run(["git", "-C", str(ARTICLE4), "rev-parse", "--show-toplevel"],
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
    def test_checksum_list_covers_every_file_and_matches(self):
        listed = {}
        for line in (DIR / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
            digest, name = line.split(" *", 1)
            listed[name] = digest
        present = {p.relative_to(DIR).as_posix() for p in DIR.rglob("*") if p.is_file()}
        self.assertEqual(present - {"SHA256SUMS.txt"}, set(listed))
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((DIR / name).read_bytes()).hexdigest(), digest, name)

    def test_numbers_of_the_text_follow_the_json(self):
        r = run(["prog/check_text_numbers.py"], DIR)
        out = r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")
        self.assertEqual(r.returncode, 0, out[-2000:])
        self.assertIn("failures 0", out)

    def test_model_of_units_is_reproduced(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run(["prog/units_needed.py", "--out", str(Path(tmp) / "units_needed.json")], DIR)
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
            self.assertEqual((Path(tmp) / "units_needed.json").read_bytes(), (DIR / "units_needed.json").read_bytes())

    def test_no_machine_paths(self):
        for p in DIR.rglob("*"):
            if p.is_file() and p.suffix in (".md", ".json", ".py", ".txt"):
                text = p.read_text(encoding="utf-8")
                self.assertNotIn("F:/", text, p.name)
                self.assertNotIn("claude-checks", text, p.name)


class Rerun(unittest.TestCase):
    def test_archives_and_stand_journals_are_recounted_identically(self):
        root, reason = repository(PINNED)
        if root is None:
            self.skipTest(reason)
        with tempfile.TemporaryDirectory() as tmp:
            for program, name in (("coverage4_retro.py", "coverage4_retro.json"), ("readiness33.py", "readiness33.json")):
                r = run([str(DIR / program), "--from-git", root, "--out", str(Path(tmp) / name)], tmp)
                self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
                self.assertEqual((Path(tmp) / name).read_bytes(), (DIR / name).read_bytes(), name)

    @unittest.skipUnless(os.environ.get("CV_SLOW") == "1", "rerun of acceptance_power.py takes about 30 s; set CV_SLOW=1")
    def test_acceptance_model_is_reproduced(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run([str(DIR / "acceptance_power.py"), "--out", str(Path(tmp) / "acceptance_power.json")], tmp)
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
            self.assertEqual((Path(tmp) / "acceptance_power.json").read_bytes(),
                             (DIR / "acceptance_power.json").read_bytes())


if __name__ == "__main__":
    unittest.main()
