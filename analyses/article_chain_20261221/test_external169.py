"""Small independent checks on the retrospective Theta audit. No network."""
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import external169 as e


def job(key,start,first,length=20,end=30):
    return e.Job(key,0,start,end,length,first,first+1)


class ThetaAudit(unittest.TestCase):
    def test_strict_boundaries(self):
        for t in (10,30):
            c = e.probe([job(1,10,t)])
            self.assertEqual((c["with_id"],c["none"]),(0,1))
        c = e.probe([job(1,10,11)])
        self.assertEqual((c["with_id"],c["single_correct"]),(1,1))

    def test_tied_reservations_cannot_be_chosen_by_key(self):
        jobs = [job(1,10,17),job(2,10,17)]
        c = e.probe(jobs)
        self.assertEqual(c,e.probe(jobs[::-1]))
        self.assertEqual((c["with_id"],c["multiple"],c["latest_tied"]),(2,2,2))
        self.assertEqual(c["latest_correct"],0)

    def test_latest_can_be_wrong_and_future_end_is_hidden(self):
        a,b = job(1,10,20),job(2,15,16,end=17)
        c = e.probe([a,b])
        self.assertEqual(c,e.probe([a,b._replace(end=28)]))
        self.assertEqual((c["latest_correct"],c["latest_wrong"]),(1,1))
        with self.assertRaises(ValueError):
            e.probe([a,a])

    def test_overlapping_application_ranges(self):
        spans = [(1,5),(2,3),(5,7),(9,10),(9,10)]
        c = e.occupied(spans)
        timeline = [sum(a<=i<b for a,b in spans) for i in range(1,10)]
        self.assertEqual(c["busy_s"],sum(n>0 for n in timeline))
        self.assertEqual(c["parallel_s"],sum(n>1 for n in timeline))
        self.assertEqual(c["peak"],max(timeline))
        self.assertEqual((c["gaps"],c["gap_s"],c["same_bounds"]),(1,2,2))
        self.assertEqual(c,e.occupied(spans[::-1]))
        self.assertEqual(e.aggregate({1:spans,2:spans})["max_parallel"],2)
        with self.assertRaises(ValueError):
            e.occupied([(5,5)])

    def test_graph_coordinates_cannot_be_rounded_away(self):
        self.assertEqual(e.invert(31.0,100,1840),101)
        with self.assertRaises(ValueError):
            e.invert(31.00001,100,1840)
        with self.assertRaises(ValueError):
            e.invert(31.0,100,100)

    def test_invalid_archive(self):
        with TemporaryDirectory() as path:
            f = Path(path) / "data.tgz"
            f.write_bytes(b"not the study data")
            with self.assertRaises(ValueError):
                e.audit(f)

    def test_scope_and_totals(self):
        data = json.loads((e.BASE/"external169.json").read_text("utf-8"))
        self.assertEqual(data["sha256"],e.PIN)
        self.assertIsNone(data["incident_validation"])
        self.assertIsNone(data["decision_latency"])
        self.assertIsNone(data["per_read_accuracy"])
        c = Counter(data["assignment"])
        self.assertEqual(c["n"],c["single"]+c["multiple"]+c["none"])
        self.assertEqual(c["n"],c["latest_correct"]+c["latest_tied"]+c["latest_wrong"]+c["none"])
        for k in ("plots","plots_in_year"):
            rows = data[k]
            self.assertEqual(rows["busy_s"]+rows["gap_s"],rows["envelope_s"])
            self.assertLessEqual(rows["parallel_s"],rows["busy_s"])
