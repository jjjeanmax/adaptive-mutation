"""Tests for joint/shadow49_check.py (message 16 of Codex, approval49 shadow pairs, PURPOSE_BOUND49.md).

Run from analyses/claude_validation/article3:

    CV_MAIN_ROOT=<checkout of main> python -X utf8 -B -m unittest tests.test_joint_shadow49 -v

The classes Bound and Rules use synthetic numbers and need no archive.  The classes Archive
and AlteredCopies need closed_loop/approval49 (located through common/paths.py); they are
skipped with a message when it is absent.  A skip is not a pass.  AlteredCopies writes
altered COPIES of the primary files into a temporary directory and checks that every
alteration makes a check fail; nothing in the checkout is changed.
"""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from joint import shadow49_check as S  # noqa: E402

SERIES = S.series_dir()
OLD = S.paths.closed_loop_series("disagreement48")
SKIP = "series approval49 is not available: set CV_MAIN_ROOT to a checkout of main c10df67"
TOTALS = {"q0": 160, "q1": 32, "q2": 32, "q3": 32, "q4": 32, "q5": 32}
CONFLICT = {"q0": 20, "q1": 4, "q2": 4, "q3": 4, "q4": 4, "q5": 4}
PAIRS = {"q1": 4, "q2": 4, "q3": 4, "q4": 4, "q5": 4}


class Bound(unittest.TestCase):
    def test_numbers_of_purpose_bound49(self):
        b = S.bound_numbers(TOTALS, CONFLICT, PAIRS)
        self.assertEqual(b["exclusion_budget"], {"q0": 8, "q1": 1, "q2": 1, "q3": 1, "q4": 1, "q5": 1})
        self.assertEqual(b["required_correct"]["q0"], 128)
        self.assertEqual(b["required_total"], 258)
        self.assertEqual(b["max_correct_on_pairs_dp"], 13)
        self.assertEqual(b["max_correct_on_pairs_exhaustive"], 13)
        self.assertEqual(b["lagrangian_dual_at_lambda_1_mu_1"], "13/1")
        self.assertEqual(b["reachable_total"], 253)
        self.assertEqual(b["best_min_rate_by_resolved_pairs_dp"], {"0": "25/32", "1": "25/32", "2": "127/160",
                                                                    "3": "4/5"})
        self.assertEqual(b["best_min_rate_by_resolved_pairs_exhaustive"], b["best_min_rate_by_resolved_pairs_dp"])
        self.assertTrue(b["example_layout"]["meets_all"])

    def test_bound_moves_with_the_budget(self):
        # A larger routine class gives a larger q0 budget: 10 instead of 8, so 5 + 10 = 15.
        totals = dict(TOTALS, q0=200)
        b = S.bound_numbers(totals, CONFLICT, PAIRS)
        self.assertEqual(b["exclusion_budget"]["q0"], 10)
        self.assertEqual(b["max_correct_on_pairs_dp"], 15)
        self.assertEqual(b["max_correct_on_pairs_exhaustive"], 15)
        self.assertEqual(b["lagrangian_dual_at_lambda_1_mu_1"], "15/1")

    def test_only_three_answer_vectors_are_undominated(self):
        vec = S.option_vectors()
        self.assertEqual(sum(vec.values()), 63 * 5)
        b = S.bound_numbers(TOTALS, CONFLICT, PAIRS)
        self.assertEqual(len(b["undominated_vectors"]), 3)


class Rules(unittest.TestCase):
    A, B = "a" * 32, "b" * 32

    def history(self, decision, final, who=None):
        who = who or dict(session="1" * 32, task="2" * 32, operation="3" * 32)
        return dict(ref="c" * 32, version=4, pair=[self.A, self.B], box=self.A, binding=who,
                    events=[[1, 0, "issue", self.A], [2, 1, "propose", self.B], [3, 2, decision, self.B],
                            [4, 3, final, self.B]]), who

    def test_only_accepted_and_confirmed_transfer_moves(self):
        for decision, final, expected in (("accept", "confirm", self.B), ("accept", "cancel", self.A),
                                          ("reject", "close", self.A)):
            h, who = self.history(decision, final)
            self.assertEqual(S.own_destination(h, who, self.A), expected)

    def test_unusable_histories_raise(self):
        h, who = self.history("accept", "confirm")
        for bad in (dict(h, events=h["events"][:-1]), dict(h, binding=dict(who, task=who["session"])),
                    dict(h, version=3)):
            with self.assertRaises(S.CheckFailed):
                S.own_destination(bad, who, self.A)
        h2, _ = self.history("reject", "confirm")
        with self.assertRaises(S.CheckFailed):
            S.own_destination(h2, who, self.A)

    def test_shortage(self):
        rows = [[self.A, 10, 0, 20], [self.A, 10, 1, 2], [self.A, 10, 2, -15],
                [self.B, 10, 0, 20], [self.B, 10, 1, 2], [self.B, 10, 2, -10]]
        self.assertEqual(S.own_shortage(rows, self.A), self.A)
        rows[2][3] = -10
        self.assertIsNone(S.own_shortage(rows, self.A))


def copy_tree(root):
    """Minimal copy of the files the program reads, with the repository layout."""
    for rel in (S.REL_SERIES,):
        shutil.copytree(SERIES, Path(root) / rel, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (Path(root) / S.REL_OLD / "observed").mkdir(parents=True)
    for n in ("truth.jsonl", "calls.jsonl"):
        shutil.copyfile(OLD / "observed" / n, Path(root) / S.REL_OLD / "observed" / n)
    for n in ("PURPOSE_BOUND49.md", "purpose_bound49.py"):
        shutil.copyfile(S.paths.chain_item(n), Path(root) / S.REL_CHAIN / n)


@contextlib.contextmanager
def main_root(root):
    old = os.environ.get("CV_MAIN_ROOT")
    os.environ["CV_MAIN_ROOT"] = str(root)
    try:
        yield
    finally:
        if old is None:
            del os.environ["CV_MAIN_ROOT"]
        else:
            os.environ["CV_MAIN_ROOT"] = old


def rewrite_jsonl(path, change):
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    rows = [change(r) for r in rows]
    path.write_bytes(b"".join(json.dumps(r, separators=(",", ":"), sort_keys=True).encode() + b"\n"
                              for r in rows))


def refresh_index(obs):
    index = json.loads((obs / "index.json").read_bytes())
    for n in index:
        index[n] = S.file_sha(obs / n)
    (obs / "index.json").write_bytes(json.dumps(index, sort_keys=True).encode())


@unittest.skipIf(SERIES is None or OLD is None, SKIP)
class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stored = json.loads(S.OUTPUT.read_bytes())
        with contextlib.redirect_stderr(io.StringIO()):
            cls.fresh = S.compute(None, cls.stored)

    def test_stored_json_equals_fresh_recount(self):
        self.assertEqual(json.loads(S.dump(self.fresh)), self.stored)

    def test_all_checks_hold(self):
        self.assertTrue(self.fresh["all_checks_hold"], [k for k, v in self.fresh["checks"].items() if not v])

    def test_revision_and_relative_paths(self):
        self.assertEqual(self.stored["main_revision"], "c10df67")
        for rel in self.stored["primary_sha256"]:
            self.assertTrue(rel.startswith("analyses/"), rel)
        self.assertNotRegex(S.dump(self.stored), r"[A-Za-z]:[\\/]")

    def test_twenty_pairs_each_mode_and_equal_content(self):
        for mode, v in self.fresh["pairs"]["per_mode"].items():
            self.assertEqual(v["pairs"], 20, mode)
            self.assertEqual(v["pairs_with_equal_normalised_predecision_content"], 20, mode)
            self.assertEqual(v["answers_and_actions"]["answer_equal"], 20, mode)
            self.assertEqual(v["answers_and_actions"]["applied_equal"], 20, mode)
        self.assertEqual(self.fresh["pairs"]["per_mode"]["ledger_phase"]["answers_and_actions"]["both_phases_q0"], 20)

    def test_every_codex_number_reproduced(self):
        bad = [c for c in self.fresh["comparison_with_codex"] if not c["reproduced"]]
        self.assertEqual(bad, [])


@unittest.skipIf(SERIES is None or OLD is None, SKIP)
class AlteredCopies(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        copy_tree(self.root)
        self.obs = self.root / S.REL_SERIES / "observed"
        truth = [json.loads(x) for x in (self.obs / "truth.jsonl").read_bytes().splitlines()[1:]]
        self.extra_op = next(t["identity"]["operation"] for t in truth
                             if t["case"] == "shadow" and t["extra"] and t["policy"] == "ledger_phase"
                             and t["link"] != "missing")

    def tearDown(self):
        self.tmp.cleanup()

    def compute(self):
        with main_root(self.root), contextlib.redirect_stderr(io.StringIO()):
            return S.compute()

    def test_unaltered_copy_passes(self):
        self.assertTrue(self.compute()["all_checks_hold"])

    def test_changed_posting_amount_in_a_shadow_pair_fails(self):
        def change(r):
            reply = r.get("reply", r)
            if (reply.get("kind") == "reserve" and reply["identity"]["operation"] == self.extra_op):
                reply["answer"]["ledger"]["movements"][0][3] += 1
            return r
        rewrite_jsonl(self.obs / "calls.jsonl", change)
        rewrite_jsonl(self.obs / "recorder.jsonl", change)
        refresh_index(self.obs)
        result = self.compute()
        self.assertTrue(result["checks"]["index_files_match"])
        self.assertFalse(result["checks"]["normalised_content_equal_all_modes"])
        self.assertFalse(result["all_checks_hold"])

    def test_changed_answer_in_a_shadow_pair_fails(self):
        def change(r):
            if "answer" in r and r["identity"]["operation"] == self.extra_op:
                r["answer"]["phases"] = ["q5"]
            return r
        rewrite_jsonl(self.obs / "issued.jsonl", change)
        refresh_index(self.obs)
        result = self.compute()
        self.assertFalse(result["checks"]["answers_and_actions_equal_all_modes"])
        self.assertFalse(result["checks"]["ledger_phase_both_q0"])
        self.assertFalse(result["all_checks_hold"])

    def test_altered_replay_number_fails(self):
        path = self.root / S.REL_SERIES / "replay.json"
        data = json.loads(path.read_bytes())
        data["current"]["reversed"]["excluded"] = 259
        path.write_bytes(json.dumps(data).encode())
        result = self.compute()
        self.assertFalse(result["checks"]["every_codex_number_reproduced"])
        self.assertFalse(result["all_checks_hold"])

    def test_unmatched_file_fails_index_check(self):
        with open(self.obs / "service.jsonl", "ab") as f:
            f.write(b"")
        (self.obs / "public.json").write_bytes((self.obs / "public.json").read_bytes() + b" ")
        result = self.compute()
        self.assertFalse(result["checks"]["index_files_match"])


class Program(unittest.TestCase):
    def test_absent_series_gives_exit_status_2(self):
        if (S.paths.REPO_ROOT / "analyses" / "article_chain_20261221" / "closed_loop" / "approval49").is_dir():
            self.skipTest("this branch already contains approval49; status 2 cannot be produced here")
        with tempfile.TemporaryDirectory() as empty, main_root(empty), \
                contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(S.main([]), 2)


if __name__ == "__main__":
    unittest.main()
