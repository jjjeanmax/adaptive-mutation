"""Synthetic scope and clock checks. No cloud access or primary CSV required."""
import json
from pathlib import Path
import unittest

import rucio145 as r


def row(key, sub, start, end, rule="r", created=0, state="D"):
    return r.Attempt(key, rule, state, created, sub, start, end)


class RucioTest(unittest.TestCase):
    def test_strict_boundaries(self):
        x = row("A", 2, 4, 6)
        self.assertEqual([r.label(x, t) for t in range(3, 8)],
                         ["queued", "boundary", "active", "boundary", "finished"])
        self.assertEqual(r.label(row("B", 2, 3, 3), 3), "boundary")

    def test_next_batch_does_not_depend_on_file_order_or_truth(self):
        rows = [row("A", 1, 2, 5), row("B", 1, 6, 8), row("C", 3, 3, 7),
                row("D", 8, 8, 10), row("E", 8, 8, 10)]
        expected = {"A": 3, "B": 3, "C": 8}
        for sample in [rows, rows[::-1], [row("A", 1, 1, 1, state="F"), *rows[1:]]]:
            self.assertEqual({x.key: t for x, t in r.schedule(sample, "submitted")}, expected)
        self.assertEqual(r.audit(rows), r.audit(rows[::-1]))

    def test_no_cross_rule_and_no_creation_at_equal_time(self):
        rows = [row("A", 2, 4, 5), row("B", 3, 5, 6, rule="other"),
                row("C", 7, 8, 9, created=2), row("D", 9, 10, 11, created=3)]
        counts = r.audit(rows)
        self.assertEqual(counts["next_submission"]["labels"], {"finished": 1, "boundary": 1})
        self.assertEqual(counts["next_creation_after_submission"]["labels"], {"queued": 1})

    def test_rule_activity_cannot_label_a_sibling_attempt(self):
        rows = [row("X", 1, 2, 9), row("Y", 1, 5, 8), row("Z", 1, 1, 2),
                row("P", 4, 9, 10)]
        result = r.audit(rows)
        self.assertEqual(result["pairs_with_strict_overlap"], 1)
        counts = result["next_submission"]
        self.assertEqual(counts["labels"], {"finished": 1, "queued": 1, "active": 1})
        self.assertEqual(counts["another_attempt_strictly_active"], {"queued": 1, "finished": 1})
        self.assertEqual(counts["strict_false_active"], 2)
        self.assertEqual(counts["mixed_batches_even_without_finished"], 1)
        self.assertEqual(counts["min_binary_errors_by_batch_only_without_finished"], 1)

    def test_equal_and_adjacent_bins_do_not_support_a_deadline(self):
        rows = [row("X", 1, 1, 1, state="F"), row("Y", 1, 2, 3), row("Z", 1, 3, 5)]
        result = r.audit(rows)
        expected = {"same_bin": 1, "adjacent_bins": 1, "two_or_more": 1}
        self.assertEqual(result["queue_seconds"], expected)
        self.assertEqual(result["transfer_seconds"], expected)
        self.assertEqual(result["zero_bin_transfers_by_state"], {"F": 1})
        self.assertEqual(result["pairs_with_strict_overlap"], 0)
        self.assertEqual(result["next_submission"]["probes"], 0)

    def test_no_key_leaks_and_no_inferred_previous_attempt(self):
        rows = [r.Attempt("secret1", "secret2", "D", 0, 1, 2, 8, 1, "secret3")]
        counts = r.audit(rows)
        self.assertEqual(counts["previous_id_in_sample"], 0)
        self.assertEqual(counts["with_previous_id"], 1)
        self.assertNotIn("secret", json.dumps(counts))
        with self.assertRaises(ValueError):
            r.audit(rows + rows)

    def test_time_validation_including_date_rollover(self):
        record = dict(id="x", rule_id="r", state="D", created="2019-06-06 23:59:59",
                      submitted="2019-06-07 00:00:00", started="2019-06-07 00:00:01",
                      ended="2019-06-07 00:00:02", retry_count="0", previous_attempt_id="",
                      RTIME="1.0", QTIME="1.0", NTIME="1.0")
        x = r.parse(record)
        self.assertEqual(x.ended - x.created, 3)
        for changes in (dict(NTIME="2.0"), dict(state="U"), dict(id=""),
                        dict(started=record["created"], QTIME="-1", NTIME="3")):
            with self.assertRaises(ValueError):
                r.parse({**record, **changes})

    def test_unpinned_input_is_rejected(self):
        with self.assertRaises(ValueError):
            r.read(Path(__file__))
