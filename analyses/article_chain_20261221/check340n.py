import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import check340r as b
from negative340 import Negative
from phase_request_outcome_history import Note


class Tests(unittest.TestCase):
    def issue(self,kind=0,ok=False):
        self.m = Negative(b.Lane)
        self.m.issue(b.event(0,"a","y"))
        self.m.finish("a",ordinary=b.ordinary("a","y"))
        self.m.issue(b.event(1,"gap",kind=kind))
        self.m.finish("gap",authorizations=())
        return self.m.issue(b.event(5,"b",notes=(Note("gap","x","x",2,4,ok),)))

    def test_denial_unknown_is_union(self):
        self.assertEqual(self.issue(),28)
        self.assertEqual(self.m.joined,0)
        self.assertEqual(self.m.tracks[0].pending[0].bits,1)
        self.m.finish("b",ordinary=b.ordinary("b"))
        self.assertEqual(self.m.issue(b.event(6,"c"),snapshots={"gap":b.denied(5,"gap")}),28)
        self.assertEqual(self.m.joined,1)

    def test_known_open(self):
        self.assertEqual(self.issue(kind=3),4)

    def test_success_alone_does_not_restore(self):
        self.assertEqual(self.issue(kind=3,ok=True),63)

    def test_later_success_inconsistent(self):
        self.assertEqual(self.issue(),28)
        self.m.finish("b",ordinary=b.ordinary("b"))
        r=b.r.Receipt("gap","x","z",200,6)
        self.assertEqual(self.m.issue(b.event(7,"c"),snapshots={"gap":((r,),())}),63)
        self.assertEqual(self.m.reason,"contradiction")

    def test_foreign_or_equal(self):
        for key,t in (("x",5),("y",3)):
            m=Negative(b.Lane)
            m.issue(b.event(1,"gap",kind=3))
            m.finish("gap",authorizations=())
            self.assertEqual(m.issue(b.event(5,"b",notes=(Note("gap",key,key,2,t,False),))),63)
            self.assertEqual(m.reason,"invalid note")

    def test_ordinary_denied_post_and_unavailable_status(self):
        for status in (None,401):
            m=b.r.Isolated(b.Lane)
            m.issue(b.event(0,"a","y"))
            m.finish("a",ordinary=b.ordinary("a","y"))
            m.issue(b.event(1,"gap",kind=0))
            payload=b.r.Result("gap","x",status,False),None,None
            self.assertTrue(m.finish("gap",ordinary=payload))
            mask=m.issue(b.event(5,"b",notes=(Note("gap","x","x",2,4,False),)))
            self.assertEqual(mask,8 if status is None else 16)
            self.assertEqual(mask&self.issue(),mask)


if __name__=="__main__":
    unittest.main()
