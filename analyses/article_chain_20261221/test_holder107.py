"""Holder-side regressions for diagnostic105/1 and diagnostic107/1.

Synthetic records, no archive or receiver required.
"""
from copy import deepcopy
import unittest

import external105 as ex
from test_external105 import evaluate, fixture, interval, receipt


class HolderAudit107(unittest.TestCase):
    version = "107"

    def setUp(self):
        self.plan, self.answers, self.labels, _ = fixture(self.version)
        self.routine = self.plan["tasks"][0]["task"]
        self.packet = next(row for row in self.answers["rows"] if self.matches(row))
        self.packet["responses"] = [[4, 6, "uncertain"], [5, 1, "observed"]]
        self.rx = receipt(self.answers)

    def matches(self, row):
        return row["task"] == self.routine and row["mode"] == "agree" and row["tick"] == 5

    def metrics(self):
        report = evaluate(self.plan, self.answers, self.labels, self.rx)
        self.assertEqual(report["clock"], "replay")
        self.assertEqual(report["version"], "diagnostic" + self.version + "/1")
        self.assertEqual(set(report["all"]), set(self.plan["models"]))
        return report["all"]["agree"]

    def test_partial_packet_cannot_hide_a_wrong_receipt(self):
        full = self.metrics()
        self.assertEqual(full["receipt"][0]["n"], 3)
        self.assertEqual(full["receipt"][0]["wrong"], 1)
        self.assertEqual(full["tasks_with_wrong_receipt"], 1)
        first, second = [r for r in self.rx["rows"] if self.matches(r)]
        # The proof for request 4 binds the whole received packet, including
        # the wrong answer for request 5. Only its separate receipt is omitted.
        self.assertEqual(first["reply_sha256"], ex.digest(ex.pack(
            {"packet": self.packet, "request": 4})))
        self.rx["rows"].remove(second)
        with self.assertRaisesRegex(ValueError, "incomplete packet"):
            self.metrics()

    def test_every_strict_subset_of_three_reply_packet_rejected_in_each_mode(self):
        for mode in self.plan["models"]:
            for row in self.answers["rows"]:
                if row["mode"] == mode and row["task"] == self.routine:
                    if row["tick"] == 5:
                        row["responses"] = []
                    if row["tick"] == 6:
                        row["responses"] = [[i, 0, "observed"] for i in (4, 5, 6)]
            self.rx = receipt(self.answers)
            self.metrics()
            rows = self.rx["rows"]
            for mask in range(1, 7):
                with self.subTest(mode=mode, mask=mask):
                    self.rx["rows"] = [r for r in rows if r["mode"] != mode
                                       or r["task"] != self.routine or r["tick"] != 6
                                       or mask & (1 << (r["request"]-4))]
                    with self.assertRaisesRegex(ValueError, "incomplete packet"):
                        self.metrics()

    def test_even_resealed_artifacts_cannot_mix_contract_versions(self):
        other = "107" if self.version == "105" else "105"
        for index in (1, 2, 3):
            parts = deepcopy([self.plan, self.answers, self.labels, self.rx])
            parts[index]["version"] = parts[index]["version"].replace(self.version, other)
            if index == 1:
                parts[3]["answers_sha256"] = ex.digest(ex.pack(parts[1]))
            with self.subTest(index=index), self.assertRaises(ValueError):
                evaluate(*parts)
        self.plan["models"] = fixture(other)[0]["models"]
        raw = ex.pack(self.plan)
        with self.assertRaises(ValueError):
            ex.decode_plan(raw, ex.digest(raw))

    def test_whole_packet_loss_keeps_both_requests_in_the_cut_denominator(self):
        self.rx["rows"] = [r for r in self.rx["rows"] if not self.matches(r)]
        m = self.metrics()
        self.assertEqual(m["missing_receipts"], 2)
        self.assertEqual(m["cut"][0]["n"], 4)
        self.assertEqual(m["cut"][0]["missing_receipt"], 2)
        self.assertEqual(m["cut"][2]["missing_receipt"], 0)
        self.assertEqual(m["receipt"][2]["n"], 3)

    def test_competing_only_for_the_two_augmented_modes(self):
        for row in self.answers["rows"]:
            if row["mode"] != "agree" and row["task"] == self.routine and row["tick"] == 5:
                row["responses"] = [[4, 6, "uncertain"], [5, 6, "competing"]]
        result = evaluate(self.plan, self.answers, self.labels, receipt(self.answers))
        for mode, counts in result["all"].items():
            self.assertEqual(counts["cut"][0]["uncertain"], 2 if mode == "agree" else 3)
        self.packet["responses"][1] = [5, 6, "competing"]
        with self.assertRaisesRegex(ValueError, "unknown reason"):
            evaluate(self.plan, self.answers, self.labels, receipt(self.answers))

    def test_no_external_timing_credit_for_replay_even_with_complete_metadata(self):
        self.labels["origin"] = "external"
        result = evaluate(self.plan, self.answers, self.labels, self.rx)
        for group in result["external_candidates"].values():
            for counts in group.values():
                self.assertEqual(counts["tasks"], 0)
        self.assertEqual(result["requests_per_mode"], 8)

    def test_clock_interval_and_two_jobs_in_one_session(self):
        # The transition on task B is somewhere in [250, 252] ms. Its left
        # limit at 250 ms is certainly q2, but the delivery instant is not.
        self.labels["tasks"][1]["intervals"] = [
            interval(2, stop=251_000_000, right=1_000_000),
            interval(None, start=251_000_000, left=1_000_000),
        ]
        self.labels["tasks"].reverse()
        self.rx["rows"].reverse()
        m = self.metrics()
        self.assertEqual((m["cut"][2]["n"], m["cut"][2]["timely_lower"],
                          m["cut"][2]["timely_upper"]), (2, 0, 2))
        self.assertEqual(m["cut_unlabelled"], {"boundary": 0, "absent": 2})
        self.assertEqual(m["receipt_unlabelled"], {"boundary": 2, "absent": 1, "beyond": 2})
        self.assertEqual(m["receipt"][0]["wrong"], 1)
        self.assertEqual(m["tasks_with_all_cuts_known"], 1)


class HolderAudit105(HolderAudit107):
    version = "105"


if __name__ == "__main__":
    unittest.main()
