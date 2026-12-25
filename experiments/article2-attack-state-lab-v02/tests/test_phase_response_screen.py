"""Cross-view consistency and monotonicity on all six-bit masks."""
import unittest
from phase_response_alignment import AlignedModel
from phase_response_order import PROFILE, End
from phase_response_screen import Checked, Estimates, Query, screen, ALL


def setup():
    model=AlignedModel([{(1,0,0):(0,10,0,0,0,0)}, {}, {}],[530000]*3)
    return Checked(model,([{(0,):(0,10,0,0,0,0)}]+[{} for _ in range(5)],610000))


class CheckedTransfers(unittest.TestCase):
    def test_all_subsets(self):
        for r in range(1,64):
            for s in range(1,64):
                for v in (1,2,4,8,16,32,63,3,None):
                    ans=screen(r,s,v)
                    self.assertEqual(ans&s,s)
                    self.assertEqual((r|s)&ans,ans)
                    self.assertEqual(ans, s if s==v and s.bit_count()==1 else s|r)

    def test_malformed(self):
        for bad in (-1,0,64,None,True):
            self.assertEqual(screen(bad,2,2),ALL)
            self.assertEqual(screen(2,bad,2),ALL)
            self.assertEqual(screen(ALL,1,bad),ALL)

    def test_observer_completeness(self):
        for broken in (False,True):
            o=setup()
            for i,verb in enumerate(('POST','GET','GET')):
                qry=(Query(str(i),'a',1,verb),)
                result=o.begin(i,qry,profile=PROFILE,complete=True,
                               objects_complete=not (i==1 and broken))[0]
                self.assertTrue(o.finish((End(str(i),'a',None),)))
            self.assertEqual(result.reset,ALL)
            self.assertEqual(result.compatible,2)
            self.assertEqual(result.no_objects,ALL)
            self.assertEqual(result.relaxed,ALL if broken else 2)
            self.assertEqual(result.screened,ALL)
            self.assertEqual(result.structure,ALL if broken else 2)

    def test_mixed_owners_and_rotations(self):
        o=setup()
        for i,verb in enumerate(('POST','GET')):
            q=(Query(str(i),'s'+str(i),1,verb),)
            o.begin(i,q,profile=PROFILE,complete=True,objects_complete=True)
            self.assertTrue(o.finish((End(str(i),'s'+str(i+1),None),)))
        q=(Query('aa','s2',1,'GET'),Query('bb','s3',1,'GET'))
        x,y=o.begin(3,q,profile=PROFILE,complete=True,objects_complete=True)
        self.assertEqual((x.compatible,y.compatible),(2,ALL))
        self.assertFalse(o.finish((End('bb','s2',None),End('aa','s3',None))))
        self.assertEqual(o.begin(4,q,profile=PROFILE,complete=True,objects_complete=True),
                         (Estimates(),Estimates()))

    def test_supported_profile_required(self):
        for profile in ('bad',None):
            o=setup()
            q=(Query('r','s',0,'GET'),)
            self.assertEqual(o.begin(0,q,profile=profile,complete=True,objects_complete=True),
                             (Estimates(),))
            self.assertFalse(o.finish((End('r','s',3),)))
