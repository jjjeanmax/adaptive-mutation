"""Fictional direct reads and recipient timelines, without model or archive access."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paired112 as p

STEP = 50_000_000


def rows(q, ms=1, off=0):
    return [((4+i)*STEP, (4+i+(off if i == 0 else 0))*STEP+ms*1_000_000,
             None, off if i == 0 else 0, q if not i else 6) for i in range(477)]


def assess(calls, stop=0.9, returned=0.29, index=0):
    item = p.source.Read("x", 0, "agent", 5, 200_000_000, True, (), True)
    record = {"events":[{"received_s":0.1}]}
    status = p._timeline(calls)[1]
    return p.side(record, item, index, calls, status,
                  [p.clock(t) for t in (0,stop,stop+0.01)], [5,4,5], p.clock(returned))


def stream(uid, phase, q, ns=100_000_000):
    raw = dict(source="http", method="GET", status=200, target="A", path="a", bytes=11,
               received_s=ns/1e9, occurred_s=0.09)
    actor = "legit" if not phase else "agent"
    row = dict(run_id=uid, events=[raw], truth=[dict(time_s=0, state=phase)],
               clients=[dict(actor=actor, time_s=0.15, status=200)])
    return row, [raw], {m:rows(q) for m in p.METHODS}


class FirstRequest(unittest.TestCase):
    def test_deadline_and_return_boundaries(self):
        value, flags = assess(rows(5, 250))
        self.assertEqual(value, "expired")
        self.assertEqual(flags, {"timely"})
        self.assertEqual(assess(rows(5, 251)), ("late", set()))
        self.assertEqual(assess(rows(5, 1), returned=0.201),
                         ("fresh", {"timely", "before_expiry"}))
        self.assertIn("fresh_before_return", assess(rows(5, 1))[1])

    def test_preserve_original_interval_and_no_backfill(self):
        self.assertEqual(assess(rows(5), stop=0.201)[0], "late")
        self.assertEqual(assess(rows(5), stop=0.15)[0], "late")
        self.assertEqual(assess(rows(5), index=None), ("missing", set()))
        self.assertEqual(assess(rows(6))[0], "unknown")
        self.assertEqual(assess(rows(0))[0], "wrong")

    def test_newer_unknown_outweighs_timely_old_answer(self):
        for off in (1, 2):
            value, flags = assess(rows(5, off=off))
            self.assertEqual(value, "superseded")
            self.assertIn("timely", flags)
            self.assertNotIn("fresh_before_return", flags)

    def test_missing_side_retains_pair_and_denominator(self):
        one, old = assess(rows(5)), assess(rows(5, off=1))
        missing = assess(rows(5), index=None)
        counts, hits = p.summary([missing, one, one], [one, old, one])
        self.assertEqual(counts["n"], 3)
        self.assertEqual(counts["both_timely"], 2)
        self.assertEqual(counts["missing_any"], 1)
        self.assertEqual(counts["both_fresh"], 1)
        self.assertEqual(counts["both_fresh_before_return"], 1)
        self.assertEqual(hits, {2})

    def test_cut_is_strictly_after_arrival_and_lost_event_stays_lost(self):
        a,b = stream("a",0,0), stream("b",5,5)
        pairs = {"one":[(p.source.reads(a[0])[0], p.source.reads(b[0])[0])]}
        streams = {"a":a,"b":b}
        result = lambda: p.inspect(streams, pairs)[0]["one"]["confirm"]
        self.assertEqual(result()["both_fresh"], 1)
        self.assertEqual(result()["both_before_return"], 0)
        # Delivery at the exact 200 ms cut first participates at 250 ms.
        b[1][0] = dict(b[1][0], received_s=0.2)
        self.assertEqual(result()["q5_unknown"], 1)
        b[1].clear()
        self.assertEqual(result()["q5_missing"], 1)
        self.assertEqual(result()["n"], 1)

    def test_ambiguous_event_projection_is_rejected(self):
        row, events, _ = stream("x", 0, 0)
        item = p.source.reads(row)[0]
        row["events"].append(dict(events[0], path="other"))
        with self.assertRaises(ValueError):
            p.b.cuts(row, events, [item])

    def test_equal_totals_can_hide_a_pair_exchange(self):
        x,y = stream("x",0,0), stream("y",5,5)
        u,v = stream("u",0,0), stream("v",5,0)
        y[2]["pulse"] = rows(5, off=1)
        v[2]["pulse"] = rows(5)
        streams = {r[0]["run_id"]:r for r in (x,y,u,v)}
        group = [tuple(p.source.reads(r[0])[0] for r in pair) for pair in ((x,y),(u,v))]
        tables, hits = p.inspect(streams, {"any":group})
        counts = tables["any"]["pulse"]
        self.assertEqual(hits["any"]["pulse"], {1})
        self.assertEqual(hits["any"]["confirm"], {0})
        self.assertEqual(counts["lost_q0_fresh_q5_superseded"], 1)
        self.assertEqual(counts["gained_q0_fresh_q5_wrong"], 1)

    def test_return_exactly_at_cut_does_not_count_as_prior(self):
        a = stream("a",0,0)[0]
        b = stream("b",5,5)[0]
        a["clients"][0]["time_s"] = 0.201
        b["clients"][0]["time_s"] = 0.2
        group = [(p.source.reads(a)[0], p.source.reads(b)[0])]
        self.assertEqual(p.earliest_cut([a,b], group),
                         dict(q0_before_return=1, q5_before_return=0, both_before_return=0))


if __name__ == "__main__":
    unittest.main()
