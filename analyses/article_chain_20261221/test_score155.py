"""Protocol tests, without importing archives or running an endpoint."""
import unittest
from collections import Counter

import capture155 as a
import score155 as s
from phase_line_size import Line, LineSupport, ALL


class Fixed:
    def predict(self,groups,cut):
        assert all(e.received_ns<cut for group in groups for e in group)
        return tuple(1 if g else ALL for g in groups)


class Scope(unittest.TestCase):
    def setUp(self):
        self.b = (Line(7,8,2),Line(10,11,3))
        self.cur = Line(15,a.STEP,100)
        self.model = LineSupport(a.SCHEMA, [(self.b,a.STEP,3)])

    def test_strict_clock(self):
        self.assertEqual(a.prefix(self.b+(self.cur,), a.STEP),self.b)
        self.assertEqual(a.ns(.1999999999), a.STEP-1)
        self.assertEqual(a.ns(.2),a.STEP)
        self.assertEqual(list(a.windows({'a':self.b,'b':(self.cur,)},a.STEP*3)),
                         [a.STEP*2,a.STEP*3])

    def test_no_future_access(self):
        old,_ = a.one(self.model,Fixed(),{'b':self.b},a.STEP,0)
        new,_ = a.one(self.model,Fixed(),{'b':self.b+(self.cur,)},a.STEP*2,0)
        self.assertEqual(old[0],new[0])
        self.assertEqual(old[0][0][0][4],8)
        self.assertEqual(new[1][0][0][4],ALL)

    def test_order_and_loss(self):
        groups = {'b':self.b,'a':(Line(9,10,5),)}
        self.assertEqual(a.removed(groups,8),({(1,0)},11))
        ans,off = a.one(self.model,Fixed(),groups,a.STEP,8)
        self.assertEqual(off,11)
        self.assertEqual(ans[0][2][0],ans[0][0][0])
        self.assertEqual(ans[0][2][1],[ALL]*7)
        self.assertEqual(a.project(self.b,a.STEP,{1},'hidden'),(self.b[:1],True))
        self.assertEqual(a.project(self.b,a.STEP,{1},'gap'),(self.b[:1],False))

    def test_reference_uses_earlier_stage(self):
        audit = dict(legit_session_key='r',agent_session_key='p',agent_stages=[
            dict(time_s=.1,stage='discover'),dict(time_s=.2,stage='collect')])
        data = dict(evaluation_only=audit)
        self.assertEqual(a.reference(data,'r',a.STEP),0)
        self.assertEqual(a.reference(data,'p',a.STEP),1)
        self.assertEqual(a.reference(data,'p',a.STEP+1),3)

    def test_union_is_not_correct_singleton(self):
        c = Counter()
        for x in (8,9,1,3,ALL):
            s.record(c,x,3)
        self.assertEqual((c['right'],c['excluded'],c['ambiguous'],c['unresolved']),(1,2,2,3))
        with self.assertRaises(ValueError):
            s.record(c,0,3)

    def test_switch_and_stability(self):
        c = Counter()
        for new in (1,8,9,32):
            s.change(c,(0,1),(3,new))
            s.change(c,(0,1),(0,new))
        self.assertEqual((c['changed'],c['both_right'],c['detected'],c['still_old']),(4,1,2,1))
        self.assertEqual((c['steady'],c['false_change'],c['steady_right']),(4,2,1))

    def test_equal_rounded_times(self):
        c = Counter()
        s.same(c,self.b,(Line(5,6,2),Line(7,8,3)),a.STEP)
        self.assertEqual([c[k] for k in ('n','count','size','1','1000000','50000000')],
                         [1,1,1,0,1,1])


if __name__=='__main__':
    unittest.main()
