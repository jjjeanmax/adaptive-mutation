"""series48.py and adapters/series48.py: rules on synthetic input, the stored result against a fresh
recount, and error tests on altered copies of an archive.

Run from analyses/claude_validation/common:

    CV_MAIN_ROOT=<checkout of main >= 9e14daa> python -X utf8 -B -m unittest tests.test_series48 -v

The archives ledger48 and disagreement48 are located through paths.closed_loop_series (CV_MAIN_ROOT,
then this repository).  If they are absent the archive tests are skipped with a message; a skip is
not a pass.  Evidence kind of every number checked here: recount of old logs.  Altered copies are
made in a temporary directory; the checkout is never written.
"""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common import pairs as P             # noqa: E402
from common import series48 as M          # noqa: E402
from common.adapters import series48 as S  # noqa: E402

ABSENT = [name for name in S.NAMES if S.locate(name) is None]
SKIP = "series absent: " + ", ".join(ABSENT) + " (set CV_MAIN_ROOT to a read-only checkout of main >= 9e14daa)"


class Rules(unittest.TestCase):
    """No archive needed."""

    def test_stub_is_recognised_by_data_not_by_name(self):
        ledger_direct_stub = dict(valid=True, phases=["q0", "q1", "q2", "q3", "q4", "q5"], mechanism=None,
                                  reason="observable", policy="ledger_direct", evidence="needed")
        self.assertTrue(S.is_stub(ledger_direct_stub))
        self.assertFalse(S.old_name_test(ledger_direct_stub))
        answer = dict(valid=True, phases=["q3"], mechanism="q3", reason="different", policy="ledger_phase")
        self.assertFalse(S.is_stub(answer))

    def test_every_mode_has_a_rule_in_both_series(self):
        for name in S.NAMES:
            self.assertEqual(set(S.RULES[name]), set(S.MODES))
        # the same name means a different rule in the two series
        self.assertNotEqual(S.RULES["ledger48"]["phase"], S.RULES["disagreement48"]["phase"])
        self.assertNotEqual(S.RULES["ledger48"]["ledger_phase"], S.RULES["disagreement48"]["ledger_phase"])

    def test_own_schedule_is_deterministic_and_complete(self):
        stock = [dict(link=("aligned", "aligned", "rerouted", "missing")[g % 4],
                      pairs=[[f"{g:04x}{j:02x}" + "a" * 26, f"{g:04x}{j:02x}" + "b" * 26] for j in range(10)])
                 for g in range(160)]
        first, second = M.own_schedule(7, stock), M.own_schedule(7, stock)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 1600)
        self.assertEqual(len({(r["block"], r["case"], r["extra"], r["policy"]) for r in first}), 1600)
        rerouted_goal = [r for r in first if r["link"] == "rerouted" and r["extra"] and r["case"] != "shadow"]
        # rerouted: expected = spare, the task with the goal targets the other box = need
        self.assertTrue(all(r["job"]["target"].endswith("a" * 26) for r in rerouted_goal))

    def test_statistics(self):
        self.assertEqual(M.stats([3, 1, 2, 250_000_000]),
                         dict(n=4, min=1, middle=[2, 3], max=250_000_000, at_or_over_250ms=1))
        self.assertEqual(M.astra_timing([5, 1, 3])["p50"], 3)


@unittest.skipIf(ABSENT, SKIP)
class Archives(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = M.build()
        cls.text = M.dumps(cls.out)

    def test_stored_json_equals_fresh_recount(self):
        self.assertTrue(M.STORED.is_file(), "series48.json is missing")
        self.assertEqual(M.STORED.read_text(encoding="utf-8"), self.text)

    def test_revision_and_no_internal_failure(self):
        self.assertEqual(self.out["main_revision"], "c10df67")
        self.assertEqual(M.internal_failures(self.out), [])
        self.assertNotIn(":/", json.dumps(self.out["series"]["ledger48"]["files_sha256"]))

    def test_pairs_against_control(self):
        expected = {"ledger48": {"phase": (24, 8), "observable": (24, 8), "ledger_phase": (29, 13),
                                 "ledger_direct": (29, 13)},
                    "disagreement48": {"phase": (26, 14), "observable": (26, 14), "ledger_phase": (22, 5),
                                       "ledger_direct": (22, 5)}}
        for name, modes in expected.items():
            for mode, (useful, failed) in modes.items():
                result = self.out["series"][name]["against_control"][mode]["primary"]
                self.assertEqual(result["pairs"]["useful"], useful, (name, mode))
                self.assertEqual(result["pairs"]["reverse"], 0)
                self.assertEqual(result["pairs"]["unknown"], 0)
                self.assertEqual(result["sides"]["defence"]["regular_task"]["failed"], failed, (name, mode))

    def test_two_rules_and_two_information_levels(self):
        lg = self.out["series"]["ledger48"]["rules"]["ledger_phase_vs_phase"]
        self.assertEqual(lg["comparison"]["all_assigned_blocks"]["useful_pairs"],
                         dict(only_first=11, only_second=6, both=18, neither=125, unknown=0))
        self.assertEqual(lg["comparison"]["different_actions"]["blocks"], 40)
        self.assertEqual((lg["tasks"]["different_applied"], lg["tasks"]["different_outcome"]), (68, 35))
        dg = self.out["series"]["disagreement48"]["rules"]["ledger_phase_vs_phase"]
        self.assertEqual(dg["comparison"]["all_assigned_blocks"]["difference_first_minus_second"]["useful"], -4)
        self.assertEqual((dg["tasks"]["different_applied"], dg["tasks"]["different_outcome"]), (32, 16))
        for name in S.NAMES:
            for key, info in self.out["series"][name]["information_levels"].items():
                self.assertEqual(info["tasks"]["different_applied"], 0, (name, key))
                self.assertEqual(info["comparison"]["different_actions"]["blocks"], 0, (name, key))

    def test_levels_with_data_stub_test(self):
        for name in S.NAMES:
            levels = self.out["series"][name]["levels"]
            self.assertEqual(levels["levels"]["L2"]["reached"], 640)
            self.assertEqual(levels["facts"]["L2_estimator_answer_with_policy_name_test"], 960)
            self.assertEqual(levels["fully_traceable"], {"tasks": 0, "of": 1600})

    def test_message01_quotes_and_statuses(self):
        message = self.out["message01"]
        self.assertTrue(message["available"])
        self.assertEqual(message["quotes_not_found"], 0)
        for entry in message["entries"]:
            self.assertIn(entry["status"], (M.STILL, M.FALSE, M.NARROW))
            self.assertTrue(entry["suggested_wording_ru"])

    def test_astra_numbers_reproduced(self):
        self.assertEqual(self.out["astra_numbers"]["checked"], self.out["astra_numbers"]["reproduced"])

    def test_altered_stored_number_fails_check(self):
        altered = json.loads(self.text)
        altered["series"]["ledger48"]["against_control"]["phase"]["primary"]["pairs"]["useful"] = 25
        with tempfile.TemporaryDirectory() as tmp:
            stored = Path(tmp) / "series48.json"
            stored.write_text(M.dumps(altered), encoding="utf-8", newline="\n")
            saved_stored, saved_build = M.STORED, M.build
            M.STORED, M.build = stored, (lambda: self.out)
            try:
                self.assertEqual(M.main(["--check"]), 1)
                stored.write_text(self.text, encoding="utf-8", newline="\n")
                self.assertEqual(M.main(["--check"]), 0)
            finally:
                M.STORED, M.build = saved_stored, saved_build


@unittest.skipIf(ABSENT, SKIP)
class AlteredCopies(unittest.TestCase):
    """An altered input must change the recount and fail the integrity check."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.original = S.locate("ledger48")
        cls.loaded = S.load(cls.original)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def copy(self, label):
        target = Path(self.tmp.name) / label / "ledger48" / "observed"
        shutil.copytree(self.original, target)
        return target

    @staticmethod
    def rewrite(path, change):
        lines = path.read_bytes().split(b"\n")
        out = change([json.loads(line) if line.strip() else None for line in lines])
        path.write_bytes(b"\n".join(b"" if row is None else
                                     json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
                                     for row in out))

    def test_dropped_receipt_gives_unknown_and_integrity_failure(self):
        episode = next(e for e in self.loaded["series"]["episodes"]
                       if e["plan"]["policy"] == "phase" and e["plan"]["extra"]
                       and M.PA.episode_facts(e, "reserve")["delivered"] == "no")
        operation = episode["plan"]["identity"]["operation"]
        folder = self.copy("receipt")
        self.rewrite(folder / "recorder.jsonl", lambda rows: [
            r for r in rows if not (r and r.get("kind") == "receipt" and r["identity"]["operation"] == operation
                                    and r["answer"]["slot"] == 4)])
        before = M.PA.digests(folder)
        loaded = S.load(folder)
        run = M.pipeline(loaded, "strict")
        result = P.compare_with_control(run["units"], "static", "phase")
        self.assertEqual(result["pairs"]["unknown"], 1)
        self.assertEqual(result["pairs"]["useful"], 23)
        self.assertEqual(M.integrity(loaded, before, before)["mismatched"], ["recorder.jsonl"])

    def test_changed_ledger_row_is_detected(self):
        folder = self.copy("ledger")
        done = []

        def change(rows):
            for row in rows:
                if (row and not done and row.get("peer") == "recorder" and row["reply"]["kind"] == "reserve"
                        and row["reply"]["answer"].get("ledger")):
                    row["reply"]["answer"]["ledger"][0][3] += 1
                    done.append(True)
            return rows

        self.rewrite(folder / "calls.jsonl", change)
        loaded = S.load(folder)
        eps = S.episodes(loaded)
        section = M.ledger_source_section(eps, loaded, M.schedule_check(loaded))
        self.assertEqual(section["counts"]["ledger_present_and_equal_to_initial_sqlite_rows"], 1199)

    def test_changed_allocation_breaks_the_schedule(self):
        folder = self.copy("allocation")
        allocation = json.loads((folder / "allocation.json").read_bytes())
        allocation[0]["pairs"][0].reverse()
        (folder / "allocation.json").write_bytes(json.dumps(allocation, separators=(",", ":")).encode())
        loaded = S.load(folder)
        check = M.schedule_check(loaded)
        self.assertLess(check["equal_to_own_schedule_from_seed_and_allocation"], 1600)
        before = M.PA.digests(folder)
        self.assertFalse(M.integrity(loaded, before, before)["head_stock_equals_sha256_allocation_json"])


class Message01Text(unittest.TestCase):
    """Message 01 is read from any later Astra.MD whose preamble and message-01 block are unchanged."""

    def setUp(self):
        self.original = M.message01_file()
        if self.original is None:
            self.skipTest("Astra.MD with message 01 is not available (set CV_MAIN_ROOT to a main copy)")

    def _with(self, text):
        import os
        from unittest import mock
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        (Path(tmp.name) / "Astra.MD").write_bytes(text.encode("utf-8"))
        with mock.patch.dict(os.environ, {"CV_MAIN_ROOT": tmp.name}), \
                mock.patch.object(M.paths, "REPO_ROOT", Path(tmp.name) / "absent"):
            return M.message01_file()

    def test_later_file_with_messages_on_top(self):
        head = self.original.index("\n### ") + 1
        later = (self.original[:head] + "### 24 декабря 2026 года · Claude → Codex · 99\n\nновое сообщение\n\n"
                 + self.original[head:])
        self.assertEqual(self._with(later), self.original)

    def test_changed_message_01_is_not_accepted(self):
        head = self.original.index("\n### ") + 1
        changed = self.original[:-2] + ("x" if self.original[-2] != "x" else "y") + self.original[-1:]
        later = changed[:head] + "### 24 декабря 2026 года · Claude → Codex · 99\n\nновое\n\n" + changed[head:]
        self.assertIsNone(self._with(later))


if __name__ == "__main__":
    unittest.main()
