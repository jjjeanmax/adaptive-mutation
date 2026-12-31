"""Synthetic tests without reading the incident source."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture393d as c
from score393d import evaluate, report, ambiguity
import numpy as np
import polars as pl


def rows():
    return pl.DataFrame([(1,5,9,"2024-06-02T00:00:00.900Z","X","1","file","a","TruePositive"),
                         (1,5,9,"2024-06-02T00:00:00.100Z","X","1","file","a","TruePositive"),
                         (1,5,8,"2024-06-02T00:00:00.000Z","X","2","user","b",None),
                         (1,5,8,"2024-06-02T00:00:02.000Z","Y","3","user","c",None),
                         (1,6,9,"2024-06-02T00:00:03.000Z","X","1","file","b","FalsePositive"),
                         (1,6,9,"2024-06-02T00:00:03.000Z","X","3","user","b","BenignPositive")],
                         schema=c.SOURCE+[c.GRADE],orient="row")


class Synthetic(unittest.TestCase):
    def test_grouping(self):
        grouped,meta,links,audit = c.first(rows().select(c.SOURCE))
        self.assertEqual(audit["first_alerts"],3)
        self.assertEqual(audit["detector_unknown"],1)
        self.assertEqual(audit["multi_case"],1)
        self.assertEqual(audit["ambiguous_cases"],2)
        self.assertEqual(audit["multi_time"],2)
        self.assertEqual(audit["first_ties"],1)
        self.assertEqual(audit["first_rows"],5)
        first, second = list(c.cases(grouped))
        self.assertEqual(first[1][0].profile,(("user","b"),))
        self.assertIsNone(second[1][0].detector)
        other,overlap = c.projected(meta,meta.select(c.KEY).head(1),links.select(c.AKEY),links)
        self.assertEqual(overlap["excluded_cases"],2)

    def test_missing(self):
        f,keys,alerts,stat = c.fit(rows())
        self.assertEqual(stat["conflicts"],1)
        self.assertEqual(stat["blank_some"],1)
        self.assertEqual(stat["labels"],{"unknown":1,"TruePositive":1})
        frame = rows().with_columns(pl.lit(5,dtype=pl.Int64).alias("OrgId"))
        group,meta,links,_ = c.first(frame.select(c.SOURCE))
        meta,_ = c.projected(meta,keys,alerts,links)
        x = np.array([f.predict(bundle) for k,bundle in c.cases(group)])
        labels = c.grades(frame)
        out = evaluate(meta,[None,None],x,labels)
        self.assertEqual(out["held"]["n"],1)
        self.assertEqual(out["held"]["grades"],[1,0,0])
        self.assertEqual(out["held_no_shared"]["n"],0)
        self.assertEqual(out["held"]["org_ci"],[out["held"]["change_equal_weight"]]*2)

    def test_thresholds(self):
        p = np.array([[.95,.05,0],[.05,.95,0],[.05,0,.95]])
        out = report(np.arange(3), np.stack([p]*len(c.METHODS),axis=1), np.array([1,1,2]), True)
        s = out["scores"]["pair"]
        self.assertTrue(s["passes"])
        self.assertAlmostEqual(s["brier3"],.005)
        self.assertAlmostEqual(s["ece_tp"],.05)
        self.assertAlmostEqual(s["macro_f1"],1.0)
        self.assertFalse(out["keep_for_comparison"])


if __name__ == "__main__":
    unittest.main()
