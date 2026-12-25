"""Offline checks with fabricated request labels, no source data or network."""
import json
from pathlib import Path
import unittest

from lightcap147 import (BUDGET, SEC, Execution, Request, audit_side,
                         evaluate, execution_side, groups, selected)


class LightcapTest(unittest.TestCase):
    def setUp(self):
        self.a = Request("t", SEC - 10, SEC + 20, True)
        self.x = Execution("t", SEC - 40, SEC - 30, SEC + 5, "ok")

    def test_exact_membership_and_missing_keys(self):
        left = {"a": self.a, "b": self.a}
        right = {"a": self.x, "c": self.x}
        stats, rows = groups(left, right, set(), SEC)
        self.assertEqual((stats["unequal"], rows), (1, []))
        self.assertEqual(groups({}, right, set(), SEC)[0]["execution_only"], 1)
        self.assertEqual(groups(left, {}, set(), SEC)[0]["audit_only"], 1)

    def test_registration_boundary_and_tool(self):
        for request in [Request("t", SEC, SEC+12, True), Request("other", SEC-9, SEC+12, True)]:
            stats, rows = groups({"x": request}, {"x": self.x}, set(), SEC)
            self.assertEqual((stats["union"], rows), (2, []))

    def test_orphan_and_accepted(self):
        entries = [
            ("q", "2026-01-01T00:00:00Z", "mcp_tool_request", "", "t"),
            ("q", "2026-01-01T00:00:01Z", "mcp_tool_result", "accepted", "t"),
            ("p", "2026-01-01T00:00:02Z", "mcp_tool_result", "ok", "t")]
        requests, uncertain, counts = audit_side(entries)
        self.assertEqual(counts["orphan_keys"], 1)
        self.assertIsNone(requests["q"].outcome)
        self.assertEqual(groups({"q": self.a}, {"q": self.x}, uncertain, SEC)[1], [])
        with self.assertRaises(ValueError):
            audit_side(entries + entries[:1])

    def test_repeated_terminal_uses_last_event(self):
        t = [f"2026-01-01T00:00:0{i}Z" for i in range(3)]
        events = [("a", t[0], "started", "running"), ("a", t[1], "reconciled", "cancelled"),
                  ("a", t[2], "completed", "ok")]
        rows, summary = execution_side([("a", "q", "t", "ok", t[0], t[2])], events)
        self.assertEqual(summary["multiple_end_events"], 1)
        self.assertEqual(rows["q"].last_record - rows["q"].started, 2 * SEC)

    def test_every_tenth_among_real_replies_in_order(self):
        requests = {str(i): Request("t", i, i+30, None if i == 3 else False)
                    for i in reversed(range(21))}
        self.assertEqual(selected(requests, [(0, list(requests))], "tenth"), {"10", "20"})

    def test_natural_and_hidden_can_mix(self):
        req = {"a": self.a, "b": Request("t", SEC-9, SEC+12, None)}
        ops = {"a": self.x, "b": Execution("t", SEC-40, SEC-30, SEC+5, "cancelled")}
        complete = groups(req, ops, set(), SEC)[1]
        base = evaluate(req, ops, complete, SEC, "none")[0]
        self.assertEqual(base["natural"]["correct"], 1)
        self.assertEqual(base["natural"]["ok"], 0)
        masked = evaluate(req, ops, complete, SEC, "all")[0]
        self.assertEqual(masked["natural"]["unresolved"], 1)
        self.assertEqual(masked["hidden"]["unresolved"], 1)

    def test_no_filter_on_hidden_truth(self):
        ops = {"a": Execution("t", SEC-40, SEC-30, SEC+5, "error")}
        req = {"a": self.a}
        complete = groups(req, ops, set(), SEC)[1]
        base = evaluate(req, ops, complete, SEC, "none")[0]
        self.assertEqual(base["groups"]["conflicting_status"], 1)
        masked = evaluate(req, ops, complete, SEC, "all")[0]
        self.assertEqual(masked["hidden"]["wrong"], 1)

    def test_strict_deadline_uses_later_record_and_both_origins(self):
        for delta, expected in [(0, 0), (-1, 1)]:
            request = Request("t", SEC-10, SEC-10+BUDGET+delta, True)
            report, timing = evaluate({"a": request}, {"a": self.x}, [(0, ["a"])], SEC, "all")
            self.assertEqual(timing["before_250ms"], expected)
            self.assertEqual(report["hidden"]["correct_before_250ms_from_start"], 0)

    def test_published_denominators(self):
        data = json.loads(Path(__file__).with_name("lightcap147.json").read_text(encoding="utf-8"))
        for width, out in data["windows"].items():
            groups = out["registration"]
            names = ("eligible", "audit_only", "execution_only", "unequal")
            self.assertEqual(sum(groups[name] for name in names), groups["union"])
            for col in ("requests", "executions"):
                self.assertEqual(sum(groups[name + "_" + col] for name in names), data["counts"][col])
            self.assertTrue(out["same_eligible_membership_as_started"])
            self.assertEqual(sum(out["group_sizes"].values()), groups["eligible"])
            count = sum(int(k) * v for k, v in out["group_sizes"].items())
            self.assertEqual(count, out["timing"]["n"])
            masks = out["masks"]
            self.assertEqual(masks["all"]["hidden"]["n"] + masks["all"]["natural"]["n"], count)
            self.assertEqual(masks["tenth"]["hidden"]["n"], masks["all"]["hidden"]["n"] // 10)
            for mask in masks.values():
                self.assertEqual(sum(mask["groups"].values()), groups["eligible"])
                for kind in ("natural", "hidden"):
                    s = mask[kind]
                    self.assertEqual(s["n"], s["correct"] + s["wrong"] + s["unresolved"])
                    self.assertLessEqual(s["correct_before_250ms_from_start"], s["correct"])


if __name__ == "__main__":
    unittest.main()
