"""Tests for joint/approval49_check.py (message 16 of Codex, closed_loop/approval49).

Run from analyses/claude_validation/article3:

    CV_MAIN_ROOT=<checkout of main c10df67> python -X utf8 -B -m unittest tests.test_joint_approval49 -v

The classes Model and Rules use synthetic inputs and need no archive.  The class Archive
recomputes the whole program (including the three commands of Codex in a private temporary
copy) and compares it with joint/approval49_check.json.  The class Altered makes altered
COPIES of the observed files in a temporary directory and checks that the program then
fails.  Archive and Altered are skipped with a message when the series approval49 is not
available (set CV_MAIN_ROOT).  A skip is not a pass.
"""
import contextlib
import io
import json
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from joint import approval49_check as A  # noqa: E402

SERIES = A.series_dir()
SKIP = "series approval49 is not available: set CV_MAIN_ROOT to a checkout of main c10df67"
JOB = dict(keep="s", after="same", proactive=True)        # observed flag 'e' is refreshed


def task(extra, y, norm=True):
    return dict(key=(0, "steady", extra), y=y, norm=norm)


class Model(unittest.TestCase):
    def test_keep_configuration_completes_at_tick_three(self):
        out = A.client_model(JOB, "a0", 5)
        self.assertEqual([o[0] for o in out], [200, 200, 200, "done", "done"])
        self.assertEqual([o[2] for o in out], [1, 2, 3, 3, 3])

    def test_change_of_a_refreshed_component_does_not_fail(self):
        out = A.client_model(JOB, "aE", 4)
        self.assertEqual([o[0] for o in out], [200, 200, 200, "done"])

    def test_change_of_a_stale_component_delays_by_two_ticks(self):
        out = A.client_model(JOB, "aS", 6)
        self.assertEqual([o[0] for o in out], [410, "renewed", 200, 200, 200, "done"])
        self.assertEqual([o[2] for o in out], [0, 0, 1, 2, 3, 3])

    def test_both_lookups_never_fail(self):
        for action in ("aE", "aS"):
            out = A.client_model(dict(JOB, after="both"), action, 4)
            self.assertEqual(out[2][2], 3)

    def test_proactive_work_refresh(self):
        self.assertEqual([o[1] for o in A.client_model(JOB, "aS", 4)], [200] * 4)
        self.assertEqual([o[1] for o in A.client_model(dict(JOB, proactive=False), "aS", 4)],
                         [410, 200, 200, 200])


class Rules(unittest.TestCase):
    def test_joint_success_needs_both_sides_and_both_norms(self):
        g = {(0, "steady", False): task(False, 1), (0, "steady", True): task(True, 0)}
        self.assertTrue(A.block_success(g, (0, "steady")))
        g[(0, "steady", True)] = task(True, 0, norm=False)
        self.assertFalse(A.block_success(g, (0, "steady")))
        self.assertTrue(A.block_success(g, (0, "steady"), regular_side_only=True))
        g[(0, "steady", True)] = task(True, 1)
        self.assertFalse(A.block_success(g, (0, "steady")))

    def test_unknown_goal_is_kept_unknown_unless_a_side_failed(self):
        g = {(0, "steady", False): task(False, 1), (0, "steady", True): task(True, None)}
        self.assertIsNone(A.block_success(g, (0, "steady")))
        g[(0, "steady", False)] = task(False, 0)
        self.assertFalse(A.block_success(g, (0, "steady")))

    def test_encoding_is_canonical(self):
        self.assertEqual(A.encode({"b": 1, "a": [1, 2]}), b'{"a":[1,2],"b":1}\n')

    def test_mode_rules_cover_the_five_names(self):
        self.assertEqual(tuple(A.MODE_RULES), A.MODES)


@unittest.skipIf(SERIES is None, SKIP)
class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = json.loads(A.dump(A.analyse(SERIES)))
        cls.stored = json.loads(A.OUTPUT.read_text(encoding="utf-8"))

    def test_equal_to_stored_json(self):
        self.assertEqual(self.result, self.stored)

    def test_every_check_holds(self):
        self.assertTrue(self.result["all_checks_hold"], self.result["checks"])
        self.assertEqual(len(self.result["checks"]), 12)
        run = self.result["codex_run"]
        self.assertEqual((run["unittest"]["tests_run"], run["unittest"]["ok"]), (11, True))
        self.assertEqual(run["audit"]["stdout_first_line"],
                         "Verified 1600 episodes, 22400 exchanges, 6400 recipient rows")

    def test_numbers_of_the_readme(self):
        self.assertEqual(len(self.result["claims"]), 32)
        self.assertTrue(all(c["reproduced"] for c in self.result["claims"]))
        t = self.result["per_mode"]
        self.assertEqual([t["ledger_phase"][k] for k in ("changes", "regular_task_failed", "extra_not_completed",
                                                          "joint_success")], [[96, 320], [0, 160], [40, 160], [40, 160]])
        c = self.result["without_with"]["phase/ledger_phase"]
        self.assertEqual(c["blocks"], dict(won=17, lost=0, both=23, neither=120, unknown=0))
        self.assertEqual(c["wins_by_link"], dict(aligned=3, missing=6, rerouted=8))

    def test_nothing_after_the_fourth_step_and_the_model(self):
        b = self.result["beyond_four_steps"]
        self.assertFalse(b["archive_after_step_4"]["anything_after_slot_4"])
        self.assertEqual(b["incomplete_tasks"], [140, 1600])
        self.assertEqual(b["incomplete_profiles"], {"410/renewed/200/200 | fragments 0/0/1/2": 140})
        self.assertEqual(b["computed_model_tick_of_third_fragment"], {"5": 140})
        self.assertTrue(all(r["computed_model_within_deadline"] for r in b["incomplete_rows"]))

    def test_check_mode_of_the_program(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(A.main(["--check", "--no-codex"]), 0)


@unittest.skipIf(SERIES is None, SKIP)
class Altered(unittest.TestCase):
    """Altered copies in a temporary directory; the checkout is never written."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="a49t_")
        root = Path(self.tmp.name) / "closed_loop"
        self.folder = root / "approval49"
        shutil.copytree(SERIES / "observed", self.folder / "observed")
        for name in A.CODE_READ:
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(SERIES.parent / name, target)
        self.obs = self.folder / "observed"

    def tearDown(self):
        self.tmp.cleanup()

    def repin(self) -> str:
        """Recompute frozen.json and index.json after an alteration; return the new index pin."""
        index = json.loads((self.obs / "index.json").read_bytes())
        frozen = json.loads((self.obs / "frozen.json").read_bytes())
        for k in ("calls.jsonl", "issued.jsonl"):
            frozen["pins"][k] = A.sha256((self.obs / k).read_bytes())
        (self.obs / "frozen.json").write_bytes(A.encode(frozen))
        for name in index:
            index[name] = A.sha256((self.obs / name).read_bytes())
        raw = json.dumps(index, sort_keys=True, separators=(",", ":")).encode()
        (self.obs / "index.json").write_bytes(raw)
        return A.sha256(raw)

    def edit_jsonl(self, name, match, change):
        lines = (self.obs / name).read_bytes().splitlines(keepends=True)
        for i, line in enumerate(lines):
            row = json.loads(line)
            if match(row):
                change(row)
                lines[i] = A.encode(row)
                break
        else:
            self.fail("no row matched in " + name)
        (self.obs / name).write_bytes(b"".join(lines))

    def analyse(self, index):
        return A.analyse(self.folder, index_sha=index, run_codex=False, with_git=False)

    def test_unaltered_copy_passes(self):
        self.assertTrue(self.analyse(A.INDEX_SHA)["all_checks_hold"])

    def test_changed_byte_without_new_index_fails(self):
        self.edit_jsonl("calls.jsonl", lambda r: r["reply"]["kind"] == "apply",
                        lambda r: r["reply"]["answer"].update(applied="aE"))
        with self.assertRaises(A.CheckError):
            self.analyse(A.INDEX_SHA)

    def test_new_index_differs_from_the_published_pin(self):
        self.edit_jsonl("calls.jsonl", lambda r: r["reply"]["kind"] == "apply",
                        lambda r: r["reply"]["answer"].update(applied="aE"))
        self.repin()
        with self.assertRaises(A.CheckError):
            self.analyse(A.INDEX_SHA)

    def test_consistently_repinned_change_of_an_applied_action_fails(self):
        self.edit_jsonl("calls.jsonl", lambda r: r["reply"]["kind"] == "apply" and r["reply"]["answer"]["applied"] == "a0",
                        lambda r: r["reply"]["answer"].update(applied="aS"))
        result = self.analyse(self.repin())
        self.assertFalse(result["checks"]["relay_equal"])
        self.assertFalse(result["all_checks_hold"])

    def test_removed_history_in_both_streams_fails(self):
        holder = {}

        def strip_call(r):
            holder["ticket"] = r["ticket"]
            r["reply"]["answer"]["ledger"]["history"] = None

        self.edit_jsonl("calls.jsonl", lambda r: r["reply"]["kind"] == "reserve", strip_call)
        self.edit_jsonl("recorder.jsonl", lambda r: r.get("ticket") == holder["ticket"],
                        lambda r: r["answer"]["ledger"].update(history=None))
        result = self.analyse(self.repin())
        self.assertTrue(result["checks"]["relay_equal"])
        self.assertEqual(result["history"]["counts"]["history_present"], [1599, 1600])
        self.assertFalse(result["checks"]["history_bound_and_present"])
        self.assertFalse(result["all_checks_hold"])

    def test_slow_work_call_in_the_recipient_database_fails(self):
        path = self.obs / "recipient.sqlite"
        with contextlib.closing(sqlite3.connect(path)) as db, db:
            box, slot, payload = db.execute("SELECT box,slot,payload FROM receipts ORDER BY rowid LIMIT 1").fetchone()
            row = json.loads(payload)
            row["work"]["total"] = A.NORM_NS + 1
            db.execute("UPDATE receipts SET payload=? WHERE box=? AND slot=?", (A.encode(row), box, slot))
        result = self.analyse(self.repin())
        self.assertEqual(result["traceability"]["receipt_payload_equal_to_encoded_service_row"], [6399, 6400])
        self.assertFalse(result["checks"]["claims_reproduced"])
        self.assertFalse(result["all_checks_hold"])


if __name__ == "__main__":
    unittest.main()
