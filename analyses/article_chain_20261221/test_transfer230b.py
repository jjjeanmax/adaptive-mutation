"""Protocol, boundary, counterexample and archived aggregate checks."""
import json
import unittest
from unittest.mock import patch

import transfer230b as t


class TransferChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = t.DispatchModel(json.loads((t.HERE / "model222.json").read_bytes()))
        cls.data = json.loads((t.HERE / "transfer230b.json").read_bytes())

    def test_strict_witness(self):
        for old, start, now, ok in (
                (0, 1, t.LIMIT, True), (0, 1, t.LIMIT + 1, False),
                (1, 1, 2, False), (2, 1, 3, False), (None, 1, 2, False)):
            self.assertEqual(t.signal(old, now, start, "POST", t.FORWARD), ok)
        self.assertFalse(t.signal(1, 3, 2, "GET", t.FORWARD))
        self.assertFalse(t.signal(1, 3, 2, "POST", 0))

    def test_only_49(self):
        for mask in range(1, 64):
            self.assertEqual(t.narrow(mask, False), mask)
            self.assertEqual(t.narrow(mask, True), 16 if mask == 49 else mask)

    def test_status_not_visible_at_decision(self):
        for prior, expected in ((199, False), (200, True), (299, True), (300, False)):
            def visit(status):
                return list(t.forecast(self.model, [
                    (2, 1, 0, 0, "POST", "/relay", prior),
                    (4, 3, 0, 0, "POST", "/handoff", status)]))
            a, b = visit(200), visit(500)
            self.assertEqual(a, b)
            self.assertEqual([x[1] for x in a], [False, expected])

    def test_break_in_assigned_history(self):
        for lane, expected in ((0, False), (1, True), (None, False)):
            rows = [(2, 1, 0, 0, "POST", "/relay", 200),
                    (4, 3, lane, 0, "GET", "/", 200),
                    (6, 5, 0, 0, "POST", "/handoff", 200)]
            self.assertEqual(list(t.forecast(self.model, rows))[-1][1], expected)

    def test_counterexample_fails(self):
        stream = [None] * 4
        series = [(stream, [4, 0, 5, None], 0, 0)]
        with patch.object(t, "forecast", return_value=[
                (49, True), (49, True), (32, True), (63, False)]):
            result = t.evaluate(series, self.model)
        self.assertFalse(result["supported"])
        self.assertEqual(result["changed_counterexamples"], 1)
        self.assertEqual(result["signal_counterexamples"], 2)
        self.assertEqual(result["counts"]["new_exclusions"], 1)
        self.assertEqual(result["counts"]["unresolved"], 1)

    def test_pins(self):
        for name, key in [("transfer230b.py", "script"), ("PLAN230B.md", "plan"),
                          ("model222.json", "model")]:
            self.assertEqual(t.digest(t.HERE / name), self.data[key])
        self.assertIsNone(self.data["corporate"])
        self.assertIsNone(self.data["delivery"])

    def test_conditional_series(self):
        cases = {"test": (314, 443, 65, 784, 960, 29),
                 "r04": (168, 444, 74, 771, 961, 29),
                 "r06": (1950, 2547, 372, 4478, 5507, 187)}
        self.assertEqual(self.data["parts"].keys(), cases.keys())
        for part, (unknown, signals, extra, correct, total, excluded) in cases.items():
            row = self.data["parts"][part]
            self.assertEqual(row["counts"]["unresolved"], unknown)
            self.assertEqual(row["counts"]["flow_ids"], 0)
            self.assertEqual(row["phases"]["signal"], [0, 0, 0, 0, signals, 0])
            self.assertEqual(row["phases"]["changed"], [0, 0, 0, 0, extra, 0])
            for arm, gain in (("base", 0), ("narrow", extra)):
                grades = row["grades"][arm]
                self.assertEqual(sum(r["n"] for r in grades)+unknown, t.archive.N[part])
                self.assertEqual(grades[4]["correct"], correct + gain)
                self.assertEqual(grades[4]["n"], total)
                self.assertEqual(grades[4]["excluded"], excluded)
                self.assertEqual([q for q, x in enumerate(grades)
                                  if x["passes_without_timing"]], [0, 1, 4])
                if arm == "narrow":
                    for q in (0, 1, 2, 3, 5):
                        self.assertEqual(grades[q], row["grades"]["base"][q])
