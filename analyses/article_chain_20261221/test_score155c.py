"""Audit of the support calculation and the independent scoring path."""
from collections import Counter
import unittest

import capture155 as a
import capture155c as c
import score155c as s
from phase_line_size import Line, ALL
from phase_line_wait import WaitSupport


class CeilingTests(unittest.TestCase):
    def test_budget_is_per_phase(self):
        same = Counter(q0=1,q1=10)
        cells = {1:same, 2:Counter(q0=19)}
        upper = s.limits(cells)
        self.assertEqual(upper['singleton_budget_ceiling'],dict(q0=19,q1=10))
        self.assertEqual(upper['best_without_budget'],29)
        cells[2]['q0']-=1
        self.assertEqual(s.limits(cells)['singleton_budget_ceiling']['q1'],0)

    def test_first_and_last_are_not_inputs(self):
        ev = (Line(5,10,186),)
        src = [dict(method="GET",status=200,bytes=186)]
        early = s.history_keys(ev,a.STEP,src)
        late = s.history_keys(ev,2*a.STEP,src)
        self.assertEqual(early['both'],late['both'])
        self.assertNotEqual(early['age'],late['age'])
        self.assertEqual(early['age'][-1],1)

    def test_second_disappears_recompute_equality(self):
        x = tuple(Line(i,i,186) for i in (1,2,3))
        src = tuple(dict(method=m) for m in ("GET","POST","GET"))
        model = WaitSupport(a.SCHEMA,[
            (x,a.STEP,(True,True),3,((True,),(False,),(True,))),
            (x[:2],a.STEP,(False,),0,((),())),
        ])
        clean,known,hidden,second = c.inspect(model,x,a.STEP,src,{1})
        self.assertEqual(clean,[8]*3)
        self.assertEqual(known,[ALL]*3)
        self.assertEqual(hidden,second)
        self.assertEqual(second,[1,1,9])


if __name__ == '__main__':
    unittest.main()
