"""Synthetic edge cases for causal timing and paired scoring."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'experiments'/'article2-attack-state-lab-v02'))
import binding108 as b
from test_ownership108 import event, client


def stream(t=.197,ret=.201,phase=5):
    return dict(events=[event(t)],clients=[client(ret)],truth=[dict(time_s=0,state=phase)],run_id='u')


class Boundaries(unittest.TestCase):
    def test_strict_cut_and_lag(self):
        for t,ret,at_zero,at_five in ((.192,.195,'x','pending'),(.197,.2,'pending','not_visible'),
                                       (.197,.201,'pending','not_visible')):
            r=stream(t,ret)
            a=b.ref.reads(r)
            views, proof=b.bind(r,a)
            self.assertEqual((views[0,0],views[0,5]),(at_zero,at_five))
            self.assertEqual(proof[0], b.clock(ret))
            self.assertEqual(b.returns_for(r,a)[0],b.clock(ret))

    def test_timing_separates_wait_and_registration(self):
        for t,key in [(.2,'return_by_cut'),(.201,'return_after_cut_by_answer'),
                      (.203,'return_after_answer')]:
            r=stream(ret=t)
            items=b.ref.reads(r)
            c=b.windows(r,items,b.bind(r,items)[1],b.returns_for(r,items),
                        [(200000000,201000000,0,0,5)])['q5_legit']
            self.assertEqual((c[key],c['proof_at'],c['bound_and_answer_before_return']),(1,1,0))

    def test_binding_from_other_return(self):
        r=stream(t=.19,ret=.24)
        r['events'].append(event(.192,201))
        r['clients'].append(client(.193,'agent',201))
        items=b.ref.reads(r)
        proof=b.bind(r,items)[1]
        self.assertEqual(proof[0],b.clock(.193))
        c=b.windows(r,items,proof,b.returns_for(r,items),
                    [(200000000,201000000,0,0,5)])['q5_legit']
        self.assertEqual(c['bound_and_answer_before_return'],1)

    def test_first_visible_cut_and_loss(self):
        r=stream()
        items=b.ref.reads(r)
        def cut(t):
            return b.cuts(r,[dict(r['events'][0],received_s=t)],items)[0]
        self.assertEqual(cut(.2),1)
        self.assertEqual(cut(.19999999999),0)
        self.assertIsNone(cut(24.))
        self.assertIsNone(b.cuts(r,[],items)[0])

    def test_missing_side_preserves_denominator(self):
        x=b.ref.reads(stream(phase=0))[0]
        y=b.ref.Read('u',1,'agent',5,x.cut_ns,False,x.signature,False)
        pairs={0:[(x,y)],5:[]}
        c=b.classify([x,y],pairs,{0:None,1:None})
        self.assertEqual(c['pair05'],dict(pairs=1,missing=1))
        self.assertEqual(c['q0_legit']['no_cut'],1)

    def test_return_and_phase_end_are_exclusive(self):
        r=stream()
        item=b.ref.reads(r)[0]
        def resp(t):
            return b.compare(r,item,0,[(200000000,t,0,0,5)],[0,b.clock(.201)],[5,0],b.clock(.201))
        self.assertTrue(resp(200999999)['timely_before_return'])
        self.assertFalse(resp(201000000)['before_return'])
        self.assertFalse(resp(201000000)['timely'])

    def test_no_reentry_into_original_phase(self):
        r=stream()
        item=b.ref.reads(r)[0]
        x=b.compare(r,item,0,[(200000000,203000000,0,0,5)],
                    [0,b.clock(.2),b.clock(.202)],[5,0,5],b.clock(.204))
        self.assertTrue(x['before_return'])
        self.assertFalse(x['timely'])
