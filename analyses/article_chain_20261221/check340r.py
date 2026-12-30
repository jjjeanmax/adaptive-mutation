"""Only passive local records. Run with python -I -B check340r.py."""
from pathlib import Path
import sys
import unittest
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import repeat340 as r
sys.path.insert(0,str(Path(r.__file__).resolve().parents[2] /
             'experiments/article2-attack-state-lab-v02/tests'))
from test_phase_request_fork_union import Lane,event,ordinary


def denied(t,token):
    return (r.Receipt(token,"x","x",401,t),),()


class Tests(unittest.TestCase):
    def setUp(self):
        self.obs = r.Repeat(Lane)

    def loss(self,t,token,kind=0,**kw):
        ans = self.obs.issue(event(t,token,kind=kind),**kw)
        self.obs.finish(token,authorizations=())
        return ans

    def test_overlap_conserves_both_denials(self):
        self.loss(0,"gap")
        self.assertEqual(self.loss(2,"b"),63)
        self.assertEqual(self.obs.issue(event(6,"c"),snapshots={
            "gap":denied(1,"gap"),"b":denied(4,"b")}),28)
        self.assertEqual((self.obs.peak,self.obs.joined),(9,2))
        self.assertEqual(sorted(x.pending[0].bits for x in self.obs.tracks),
                         [4]*3+[8]*3+[16]*3)

        def status(row):
            token,grants,payload = row
            return "grant" if grants else str(payload[0].status)
        codes = ("grant", "None", "401")
        self.assertEqual({(status(t.pending[0].rows[1]),status(t.pending[0].rows[3]))
                          for t in self.obs.tracks},{(a,b) for a in codes for b in codes})

    def test_partial_then_early(self):
        self.loss(0,"gap",3)
        self.loss(2,"b",3)
        self.loss(4,"c",3,snapshots={"b":denied(3,"b")})
        self.assertEqual(self.obs.joined,0)
        self.assertEqual(self.obs.issue(event(7,"d"),snapshots={
            "gap":denied(1,"gap"),"b":denied(3,"b"),"c":denied(6,"c")}),4)
        self.assertEqual(self.obs.joined,3)

    def test_receipt_disappears_even_behind_first(self):
        self.loss(0,"gap",3)
        self.loss(1,"b",3)
        self.loss(3,"c",3,snapshots={"b":((),(r.Rotation("b","x","y",0,2),))})
        self.assertEqual(self.obs.issue(event(6,"d"),snapshots={
            "gap":denied(4,"gap"),"b":denied(5,"b")}),63)
        self.assertEqual(self.obs.reason,"changed")

    def test_wrong_service(self):
        self.loss(0,"gap",3)
        self.assertEqual(self.obs.issue(event(3,"b"),snapshots={
            "gap":((),(r.Rotation("gap","x","y",1,2),))}),63)
        self.assertEqual(self.obs.reason,"conflict")

    def test_limit_no_pruning(self):
        for j,t in enumerate(("gap","b","c")):
            self.loss(j*2,t)
        self.assertEqual(self.obs.issue(event(7,"d"),snapshots={
            "gap":denied(1,"gap"),"b":denied(3,"b"),"c":denied(6,"c")}),63)
        self.assertEqual(self.obs.reason,"branches")
        self.obs.finish("d",ordinary=ordinary("d"))
        self.assertEqual(self.obs.issue(event(9,"e")),63)

    def test_queue_limit(self):
        self.loss(0,"gap",3)
        for t in range(1,10):
            self.assertEqual(self.obs.issue(event(t,str(t))),63)
            self.obs.finish(str(t),ordinary=ordinary(str(t)))
        self.assertEqual((self.obs.reason,self.obs.held),("buffer",8))

    def test_fifth_unknown(self):
        for j in range(5):
            self.loss(j,str(j),3)
        self.assertEqual(self.obs.reason,"overflow")

    def test_conflict_triggers_ambiguity_for_epoch(self):
        self.loss(0,"gap")
        incoming = denied(1,"gap")[0], (r.Rotation("gap","x","y",0,1),)
        self.assertEqual(self.obs.issue(event(2,"b"),snapshots={"gap":incoming}),63)
        self.assertEqual(self.obs.reason,"conflict")

    def test_no_future_or_foreign(self):
        for t,token in ((-1,"gap"),(0,"gap"),(3,"gap"),(4,"gap"),(2,"c")):
            self.obs=r.Repeat(Lane)
            self.loss(1,"gap")
            self.assertEqual(self.obs.issue(event(3,"b"),snapshots={
                "gap":denied(t,token)}),63)
            self.assertEqual(self.obs.reason,"receipt")

    def test_positive_without_rotation(self):
        self.loss(0,"gap")
        rp = (r.Receipt("gap","x","z",200,2),)
        self.assertEqual(self.obs.issue(event(3,"b","z"),snapshots={"gap":(rp,())}),63)
        self.obs.finish("b",ordinary=ordinary("b","z"))
        rot = (r.Rotation("gap","x","z",0,1),)
        self.assertEqual(self.obs.issue(event(4,"c","z"),snapshots={"gap":(rp,rot)}),4)
        self.assertEqual(self.obs.joined,1)

    def test_duplicate_closed_while_held(self):
        self.loss(0,"gap",3)
        self.loss(1,"gap",3)
        self.assertEqual(self.obs.issue(event(3,"c"),snapshots={"gap":denied(1,"gap")}),63)
        self.assertEqual(self.obs.reason,"snapshot")

    def test_renew_known_even_when_response_was_late(self):
        for i in range(8):
            self.loss(2*i,str(i),3)
            self.assertEqual(self.obs.issue(event(2*i+1,"a"+str(i)),
                snapshots={str(i):denied(2*i,str(i))}),1)
            self.obs.finish("a"+str(i),ordinary=ordinary("a"+str(i)))
        self.assertEqual((self.obs.lost,self.obs.joined,self.obs.peak),(8,8,1))


if __name__=="__main__":
    unittest.main()
