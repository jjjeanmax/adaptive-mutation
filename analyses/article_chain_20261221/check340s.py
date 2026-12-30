import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import check340r as b
from adjacent340 import Adjacent,Four

class Tests(unittest.TestCase):
    def early(self,cls):
        m = cls(b.Lane)
        m.issue(b.event(0,"a","y"))
        m.finish("a",ordinary=b.ordinary("a","y"))
        m.issue(b.event(1,"gap",kind=0))
        m.finish("gap",authorizations=())
        return m

    def test_isolate_neighbor_without_consuming_history(self):
        for cls in (Four,Adjacent):
            m = self.early(cls)
            self.assertEqual(m.issue(b.event(2,"b","y")),1)
            m.finish("b",ordinary=b.ordinary("b","y"))
            self.assertNotIn("b",m.tracks[0].owner)
            self.assertEqual(m.issue(b.event(3,"c")),63)
            m.finish("c",ordinary=b.ordinary("c"))
            self.assertEqual(m.issue(b.event(5,"d"),snapshots={"gap":b.denied(4,"gap")}),28)
            for t in m.tracks:
                self.assertIn("b",t.owner)
                self.assertIn("c",t.owner)

    def test_exhaustive(self):
        m = self.early(Four)
        tokens = ["gap","b","c","d"]
        for j,t in enumerate(tokens[1:],2):
            self.assertEqual(m.issue(b.event(j,t,kind=0)),63)
            m.finish(t,authorizations=())
        self.assertEqual(m.issue(b.event(10,"e",kind=0),snapshots={
            t:b.denied(8,t) for t in tokens}),28)
        self.assertEqual((m.peak,m.joined),(81,4))
        def explain(row):
            return "grant" if row[1] else str(row[2][0].status)
        self.assertEqual(81,len({tuple(map(explain,t.pending[0].rows[1::2]))
                                 for t in m.tracks}))
        m.finish("e",authorizations=())
        self.assertEqual(m.reason,"fifth")
        self.assertEqual(m.issue(b.event(11,"g","y")),63)

    def test_unknown_both(self):
        m=self.early(Four)
        self.assertEqual(m.issue(b.event(2,"b","y",kind=3)),1)
        m.finish("b",authorizations=())
        self.assertEqual(m.issue(b.event(3,"c","y")),63)

    def test_reject_conflict_behind_first(self):
        m=self.early(Four)
        m.issue(b.event(2,"b","y",kind=3))
        m.finish("b",authorizations=())
        self.assertEqual(m.issue(b.event(4,"c","y"),snapshots={"b":b.denied(3,"b")}),63)
        self.assertEqual(m.reason,"receipt")

if __name__=="__main__":
    unittest.main()
