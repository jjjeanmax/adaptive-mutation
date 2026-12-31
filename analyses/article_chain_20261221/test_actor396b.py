"""Only synthetic fixtures. No remote access, no archived data."""
from io import BytesIO
import json
import unittest
from unittest.mock import Mock
from urllib.error import HTTPError

if __package__:
    from . import actor396b as m
else:
    import actor396b as m


class TestActors(unittest.TestCase):
    def setUp(self):
        self.items = [
            m.Attempt((10,1), 0, ((1,9),)),
            m.Attempt((10,2), 11, ((12,60),)),
            m.Attempt((20,1), 41, ((61,70),)),
        ]
        self.cards = {(10,1): m.Actors(2,2), (10,2): m.Actors(2,3), (20,1): m.Actors(2,2)}

    def test_strict_delivery_and_comparators(self):
        early, repeat, other = (m.signals(it, self.items, self.cards) for it in self.items)
        self.assertTrue(early["new_trigger"])
        self.assertTrue(repeat["new_trigger"] and repeat["repeat"] and repeat["changed"])
        self.assertIsNone(repeat["either_1s"])
        self.assertTrue(repeat["either_0s"])
        self.assertFalse(other["new_trigger"] or other["changed"] or other["repeat"])
        self.assertTrue(other["other_active"])
        self.assertTrue(other["either_30s"])  # t + 30 < decision at t + 31
        self.assertIsNone(other["either_60s"])
        boundary = self.items[-1]._replace(start=40)
        self.assertIsNone(m.signals(boundary, self.items, self.cards)["either_30s"])

    def test_activity_ties_and_future_invariance(self):
        for span in [(41,43),(30,41)]:
            data = self.items.copy()
            data[1] = data[1]._replace(intervals=(span,))
            sig = m.signals(data[2], data, self.cards)
            self.assertIsNone(sig["other_active"])
            self.assertIsNone(sig["either_0s"])
        original = m.signals(self.items[2], self.items, self.cards)
        self.items[1] = self.items[1]._replace(intervals=((12,42),))
        future = m.Attempt((30,1), 42, ((42,44),))
        self.assertEqual(original, m.signals(self.items[2], self.items + [future], self.cards))

    def test_incomplete_history_and_same_run(self):
        self.cards[(10,1)] = m.MISSING
        self.assertIsNone(m.signals(self.items[1], self.items, self.cards)["new_trigger"])
        self.cards[(20,1)] = m.Actors(3,3)
        self.assertFalse(m.signals(self.items[2], self.items, self.cards)["new_trigger"])
        earlier = self.items[0]._replace(intervals=((1,23),))
        self.assertFalse(m.signals(self.items[1], [earlier], self.cards)["other_active"])
        self.cards[(20,1)] = m.MISSING
        sig = m.signals(self.items[2], self.items, self.cards)
        self.assertIsNone(sig["changed"])
        self.assertTrue(sig["either_0s"])

    def test_sums_and_aggregates(self):
        marked = (10,2),(20,1)
        out = m.summarize(self.items, self.cards, marked)
        self.assertFalse(out["same_marked_trigger"])
        self.assertEqual(out["marked"]["either_0s"]["signal"], 2)
        for group in ("all","marked","background"):
            part = out[group]
            for counts in part.values():
                if isinstance(counts, dict):
                    self.assertEqual(sum(counts.values()), part["n"])
        self.cards[(10,2)] = m.MISSING
        self.assertIsNone(m.summarize(self.items, self.cards, marked)["same_marked_trigger"])
        self.cards[(10,2)] = m.Actors(3,2)
        self.assertTrue(m.summarize(self.items, self.cards, marked)["same_marked_trigger"])

    def test_grouped_attempts_and_inconsistent_jobs(self):
        row = dict(run=10, job=1, attempt=1, revision="a", started="2026-04-04T00:00:00Z",
                   created="2026-04-04T00:00:00Z", active="2026-04-04T00:00:01Z",
                   closed="2026-04-04T00:00:10Z")
        attempts = m.attempts([row, row, dict(row,job=2)])
        self.assertEqual((len(attempts),len(attempts[0].intervals)), (1,2))
        for change in (dict(revision="b"), dict(closed=row["active"]), dict(run=11)):
            with self.assertRaises(ValueError):
                m.attempts([row, dict(row, **change)])

    def test_card_validity_and_http_404(self):
        op = Mock()
        item = self.items[0]
        card = dict(id=10,run_attempt=1,run_started_at="1970-01-01T00:00:00Z",
                    actor={"id":7}, triggering_actor={"id":8})
        for update, expected in [({}, "complete"), (dict(id=11),"mismatch"),
                                 (dict(run_attempt=2),"mismatch"),
                                 (dict(run_started_at="1970-01-01T00:00:01Z"), "mismatch"),
                                 (dict(actor=None),"partial")]:
            op.open.return_value = BytesIO(json.dumps(dict(card, **update)).encode())
            self.assertEqual(m.metadata(item, op)[1], expected)
        op.open.side_effect = HTTPError("https://example.test",404,"missing",{},None)
        self.assertEqual(m.metadata(item, op), (m.MISSING, "http_404"))


if __name__ == "__main__":
    unittest.main()
