import json
import unittest

import horizon
import warden as w


def example(**kwargs):
    return dict(Format="IDEA0", ID="x", DetectTime="2021-01-11T00:00:00.001Z", **kwargs)


def reference(rows):
    return dict(source=w.XZ, uncompressed=w.JSONL, **w.measure(rows))


class WardenTests(unittest.TestCase):
    def test_offsets_and_precision(self):
        for f in (lambda s: w.clock(s)[0], horizon.usec):
            self.assertEqual(f("2021-01-10T23:59:58.999999Z"),
                             f("2021-01-11T05:29:58.999999+05:30"))
            self.assertEqual(f("1970-01-01T00:00:00.000001+00:00"), 1)
            self.assertEqual(f("1969-12-31T23:59:59.999999Z"), -1)
            with self.assertRaises(ValueError):
                f("2021-01-12T00:00:00")
        self.assertEqual(w.clock("1970-01-01T00:00:00.01Z"), (10000, 10000))
        self.assertEqual(w.clock("1970-01-01T00:00:00Z"), (0, 1000000))
        for bad in (None, '', "2021-01-11T00:00:00.0000001Z"):
            with self.assertRaises(ValueError):
                w.clock(bad)

    def test_strict_deadline_and_sensitivity(self):
        for delta, point, sensitivity in (
                (-3, "negative", "reversed"), (-2, "negative", "open"),
                (0, "zero", "open"), (2, "under", "in_time"),
                (249997, "under", "in_time"), (249998, "under", "open"),
                (249999, "under", "open"), (250000, "boundary", "open"),
                (250001, "over", "open"), (250002, "over", "at_or_after")):
            with self.subTest(delta=delta):
                self.assertEqual(w.assess((0,1), (delta,1)), (point, sensitivity))

    def test_missing_is_not_zero_and_pairs_are_conditional(self):
        rows = [example(), example(EventTime="2021-01-11T00:00:00Z"),
                example(CreateTime="2021-01-11T00:00:00.001Z")]
        report = reference(rows)
        w.validate(report)
        self.assertEqual(report["pairs"]["02"], {"absent":3})
        self.assertEqual(report["pairs"]["01"], {"absent":2, "under":1, "open":1})
        self.assertEqual(report["pairs"]["12"], {"absent":2, "zero":1, "open":1})
        report["pairs"]["12"]["absent"] -= 1
        with self.assertRaises(ValueError):
            w.validate(report)

    def test_reject_corruption(self):
        with self.assertRaises(ValueError):
            w.measure([dict(Format="unknown")])
        r = reference([example()])
        r["source"] = "different"
        with self.assertRaises(ValueError):
            w.validate(r)

    def test_still_active_and_strict_prefix(self):
        row = example(EventTime="2021-01-11T00:00:00Z",
                      CreateTime="2021-01-11T00:00:00.250Z",
                      CeaseTime="2021-01-11T00:00:01.000001Z")
        rows = [row, example(), dict(row, CeaseTime=row["CreateTime"]),
                dict(row, DetectTime="2021-01-10T23:59:59Z")]
        report = horizon.observe(rows)
        horizon.verify(report, reference(rows))
        self.assertEqual((report["missing"],report["inverted"]), (1,1))
        self.assertEqual(report["created_at_end"], 1)
        self.assertEqual(report["created_before_end"], 1)
        c = report["offsets_ms"]
        self.assertEqual(c["0"], dict(open=2, backdated=0, seen=0, formed=0))
        self.assertEqual(c["250"], dict(open=1, backdated=1, seen=1, formed=0))
        self.assertEqual(c["1000"]["formed"], 1)
        self.assertEqual(c["5000"]["open"], 0)
        c["0"]["formed"] = 1
        with self.assertRaises(ValueError):
            horizon.verify(report, reference(rows))

    def test_published_counts(self):
        report = json.loads((w.HERE/'warden.json').read_bytes())
        w.validate(report)
        self.assertEqual(report["records"], 7981473)
        self.assertEqual(report["coverage"]["1111"], 713781)
        self.assertEqual(report["pairs"]["02"]["at_or_after"], 713781)
        self.assertEqual(report["pairs"]["01"]["negative"], 1)
        self.assertEqual(report["pairs"]["32"]["over"], 699087)
        self.assertEqual(report["pairs"]["32"]["zero"], 14694)
        audit = json.loads((w.HERE/'horizon.json').read_bytes())
        horizon.verify(audit, report)
        self.assertEqual(audit["created_before_end"], 0)
