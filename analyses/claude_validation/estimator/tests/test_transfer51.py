"""Reruns of the checks behind transfer51/TRANSFER51.md (Codex message 51).

Run from analyses/claude_validation/estimator:

    CV_R04_DATA=<root with ci_42402502702/ and ci_42482307360/> python -X utf8 -B -m unittest tests.test_transfer51 -v

CV_R04_DATA is a directory where the five lab03 r04 evidence zips of main
(experiments/article3-mutation-selection-lab-v03/results/r04/) were extracted as data.  The stdlib
programs are rerun when it is set.  The model reruns also need numpy, scipy and scikit-learn and the
commit 06c4f705 in this checkout: a private copy of the needed files of Codex is made with git archive in
a temporary directory and the frozen model is loaded only through frozen(PIN).  The longest model rerun
(w3/variants.py, a sweep over about 48600 cuts) takes under a minute here.  Missing inputs give a skip
with a message; a skip is not a pass.
"""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parents[1]
T = HERE / "transfer51"
CODEX = "06c4f705"
LABDIR = "experiments/article2-attack-state-lab-v02"
FILES = ("phase_observations.py", "phase_order.py", "state_estimator.py", "archive_transition_diagnostic_r08b.py",
         "phase_replay/benign_transfer.py", "phase_replay/http_only.py", "phase_replay/http_transfer.py",
         "phase_replay/order_fit.py", "phase_replay/replay.py", "phase_replay/transfer_result.json",
         "phase_replay/http_result.json", "phase_replay/ordered/http.json")


def run(args, cwd=None):
    return subprocess.run([sys.executable, "-I", "-X", "utf8", "-B"] + [str(a) for a in args], capture_output=True,
                          timeout=7200, cwd=cwd)


def data_root():
    root = os.environ.get("CV_R04_DATA")
    if root and (Path(root) / "ci_42402502702" / "attempt_1" / "main_eps0" / "runs").is_dir():
        return Path(root)
    return None


def private_copy(tmp):
    """Codex files of 06c4f705 extracted with git archive into tmp; returns the lab directory or a reason."""
    if not all(importlib.util.find_spec(m) for m in ("numpy", "scipy", "sklearn")):
        return None, "numpy, scipy or scikit-learn is not available"
    try:
        top = subprocess.run(["git", "-C", str(HERE), "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                             timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, "git is not available: %s" % exc
    if top.returncode != 0:
        return None, "git cannot read this checkout: " + top.stderr.strip()[:300]
    root = top.stdout.strip()
    if subprocess.run(["git", "-C", root, "cat-file", "-e", CODEX + "^{commit}"], capture_output=True).returncode:
        return None, "commit %s is absent" % CODEX
    tar = Path(tmp) / "codex.tar"
    with open(tar, "wb") as handle:
        r = subprocess.run(["git", "-C", root, "archive", CODEX] + ["%s/%s" % (LABDIR, f) for f in FILES],
                           stdout=handle, stderr=subprocess.PIPE, timeout=600)
    if r.returncode:
        return None, "git archive failed: " + r.stderr.decode("utf-8", "replace")[:300]
    with tarfile.open(tar) as archive:
        archive.extractall(Path(tmp) / "copy", filter="data")
    return Path(tmp) / "copy" / LABDIR, None


def same_text(a, b):
    return Path(a).read_bytes().replace(b"\r\n", b"\n") == Path(b).read_bytes().replace(b"\r\n", b"\n")


class Stored(unittest.TestCase):
    def test_summary_and_key_numbers(self):
        data = json.loads((T / "transfer51.json").read_text(encoding="utf-8"))
        s = data["checks_summary"]
        self.assertEqual((s["total"], s["confirmed"], s["refuted"], s["unverified"]), (22, 20, 1, 1))
        doc = (T / "TRANSFER51.md").read_text(encoding="utf-8")
        for number in ("483", "822", "1295", "1811", "422546", "451858", "12256", "11496", "84314", "1290", "43994"):
            self.assertIn(number, doc)
        summary = json.loads((T / "w1" / "recount_w1_summary.json").read_text(encoding="utf-8"))
        self.assertTrue(summary)


class RerunStdlib(unittest.TestCase):
    def setUp(self):
        self.root = data_root()
        if self.root is None:
            self.skipTest("CV_R04_DATA with the extracted lab03 r04 series not set")

    def test_windows_recount(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run([T / "w1" / "recount_w1.py", self.root, Path(tmp) / "r.json"])
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
            got = json.loads((Path(tmp) / "r.json").read_text(encoding="utf-8"))["summary"]
            self.assertEqual(got, json.loads((T / "w1" / "recount_w1_summary.json").read_text(encoding="utf-8")))

    def test_attribution(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run([T / "w2" / "attribute.py", self.root, tmp])
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
            for name in ("attribute.json", "window_examples.json"):
                self.assertEqual(json.loads((Path(tmp) / name).read_text(encoding="utf-8")),
                                 json.loads((T / "w2" / "out" / name).read_text(encoding="utf-8")), name)

    def test_independent_recounts_of_the_verifier(self):
        with tempfile.TemporaryDirectory() as tmp:
            for program, name in (("v_c6.py", "v_c6.json"), ("v_attr.py", "v_attr.json")):
                r = run([T / "v" / program, self.root, Path(tmp) / name])
                self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
                self.assertEqual(json.loads((Path(tmp) / name).read_text(encoding="utf-8")),
                                 json.loads((T / "v" / "out" / name).read_text(encoding="utf-8")), name)


class RerunModel(unittest.TestCase):
    def setUp(self):
        self.root = data_root()
        if self.root is None:
            self.skipTest("CV_R04_DATA with the extracted lab03 r04 series not set")
        self.tmp = tempfile.TemporaryDirectory()
        self.lab, reason = private_copy(self.tmp.name)
        if self.lab is None:
            self.tmp.cleanup()
            self.skipTest(reason)

    def tearDown(self):
        self.tmp.cleanup()

    def test_codex_transfer_is_reproduced(self):
        out = Path(self.tmp.name) / "transfer.json"
        r = run([self.lab / "phase_replay" / "http_transfer.py", self.root, out], cwd=self.tmp.name)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
        self.assertEqual(json.loads(out.read_bytes()), json.loads((self.lab / "phase_replay" / "transfer_result.json").read_bytes()))
        self.assertEqual(json.loads(out.read_bytes()), json.loads((T / "w3" / "out" / "out_original.json").read_bytes()))

    def test_alignment_variants(self):
        rows = Path(self.tmp.name) / "recount_w1.json"
        r = run([T / "w1" / "recount_w1.py", self.root, rows], cwd=self.tmp.name)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
        out = Path(self.tmp.name) / "variants_w1.json"
        # the fourth argument gives the client start of every episode for the variant "grid from the client start"
        r = run([T / "w1" / "variants_w1.py", self.lab, self.root, out, rows], cwd=self.tmp.name)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
        self.assertEqual(json.loads(out.read_text(encoding="utf-8")),
                         json.loads((T / "w1" / "variants_w1.json").read_text(encoding="utf-8")))

    def test_variants_and_sweep(self):
        out = Path(self.tmp.name) / "variants_out.json"
        r = run([T / "w3" / "variants.py", self.lab, self.root, out], cwd=self.tmp.name)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])
        self.assertEqual(json.loads(out.read_text(encoding="utf-8")),
                         json.loads((T / "w3" / "out" / "variants_out.json").read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
