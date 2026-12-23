"""Synthetic edge cases and invariants of the published aggregate tables."""
from pathlib import Path
import json
from unittest import TestCase

from audit import Pending, select, grade, SAMPLES, RULES, DELAYS, compare
from binding import link, audit


HERE = Path(__file__).resolve().parent


class Timelines(TestCase):
    def test_strict_boundary_and_late_receipt(self):
        starts = [(0, 0, "a"), (20, 1, "b")]
        replies = [(20, 1, "a"), (270, 2, "b")]
        p = Pending(250)
        self.assertEqual(p.before(20, starts, replies), starts[:1])
        self.assertEqual(p.before(270, starts, replies), starts)
        self.assertEqual(p.before(271, starts, replies), starts[1:])

    def test_tied_calls_preserve_all_choices(self):
        x = [(4, 1, "a"), (4, 1, "b")]
        for pair in (x, x[::-1]):
            self.assertEqual([grade(group, "a") for group in select(pair, 2)],
                             ["multiple_with"]*4)

    def test_old_result_cannot_close_a_new_call(self):
        x = [(0, 1, "k"), (10, 2, "k"), (15, 2, "k")]
        self.assertEqual(Pending(250).before(261, x, [(10, 1, "k")]), x[1:])

    def test_message_cannot_see_concurrent_duplicate(self):
        rows = [(0, "a", False), (10, "a", True), (10, "a", True)]
        self.assertEqual(list(link(rows)), [("a", 10, 2, "candidate")])
        self.assertEqual(audit(rows, {})["candidate_repeated_in_archive"], 2)

    def test_first_receipt_cannot_see_reuse(self):
        rows = [(0, "a", False), (1, "a", True)]
        later = rows + [(2, "a", True), (3, "a", False), (4, "a", True)]
        self.assertEqual(list(link(rows)), list(link(later))[:1])
        self.assertEqual([s for _, _, _, s in link(later)], ["candidate","previous_reply","reused_call"])

    def test_no_precision_from_equal_time(self):
        self.assertEqual(list(link([(0, "a", True), (0, "a", False)])),
                         [("a", 0, 1, "no_prior_call")])

    def test_published_tables(self):
        results = json.loads((HERE/"results.json").read_bytes())
        calls = json.loads((HERE/"binding.json").read_bytes())
        for summary in results.values():
            for sample in SAMPLES:
                for rule in RULES:
                    for delay in DELAYS:
                        counts = summary["total"][sample][rule][str(delay)]
                        self.assertEqual(sum(counts.values()), summary["total"]["audit"][sample])
                        for outcome, n in counts.items():
                            self.assertEqual(n, sum(summary[p][sample][rule][str(delay)][outcome]
                                                    for p in ("codex", "claude")))
        for key, counts in calls.items():
            ref = results["retrospective_session_id"][key]["audit"]
            self.assertEqual(counts["all"], ref["result_events"])
            self.assertEqual(counts["all"], sum(counts.get(k, 0) for k in
                ("candidate","no_prior_call","reused_call","previous_reply")))
            self.assertEqual(counts["candidate"] - counts.get("candidate_repeated_in_archive", 0),
                             ref["eligible"])
            self.assertEqual(counts["unique_pair_and_tool_row"] +
                             counts.get("unique_pair_no_matching_tool_row", 0), ref["eligible"])
        with self.assertRaises(ValueError):
            compare({"table":{"0":1}}, {"table":{"0":0}})
