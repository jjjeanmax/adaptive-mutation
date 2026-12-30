import random
import unittest

from phase_request_adjacent_errors import Adjacent, Errors
from phase_request_anonymous import _fork
from phase_request_calibrated import Calibrated, Contiguous, Filter
from phase_request_dual_suffix import DualSuffix, m


class DualTest(unittest.TestCase):
    def models(self, a, b, filt=Filter(frozenset())):
        err=Errors()
        err.observe_transition(('C',200,1),'D',2,5)
        reference=Adjacent(Calibrated(Contiguous(a,b),filt),err)
        compiled=DualSuffix.from_adjacent(iter(a),iter(b),reference)
        return reference,compiled

    def compare_rows(self, pair, rows):
        ref, fast = (v.stream() for v in pair)
        out=[]
        for i,op,status in rows:
            method = 'GET' if op is None or op in 'GDCRX' else 'POST'
            a=ref.issue(i,method,op)
            self.assertEqual(a,_fork(fast).issue(i,method,op))
            self.assertEqual(a,fast.issue(i,method,op))
            ref.finish(status)
            fast.finish(status)
            out.append(a)
        return out

    def test_rare_and_unsupported(self):
        base=[(('C',200,0),('D',200,1))]*24
        rare=[(('G',200,0),('D',200,3))]*2
        models=self.models(base,rare)
        self.assertEqual(self.compare_rows(models,[(0,'G',200),(1,'D',200)]),[63,10])
        self.assertEqual(self.compare_rows(models,[(0,'C',200),(1,'D',200)]),[1,34])

    def test_missing_fields_and_recovery(self):
        rng=random.Random(3017)
        def events(n):
            return [(rng.choice('GDCOOO'),rng.choice((200,200,401)),rng.randrange(4)) for i in range(n)]
        data=[[events(140) for _ in range(6)] for i in range(2)]
        base=self.models(*data)
        rows=[(i,None if i==4 else op,None if i==96 else status)
              for i,(op,status,_) in enumerate(events(260)) if i not in (48,129,130)]
        self.compare_rows(base,rows)

    def test_method_refinement(self):
        a=[(('G',200,1),('C',200,1))]*6+[(('O',200,2),('C',200,2))]*6
        b=[(('D',200,1),('C',200,1))]*6+[(('H',200,2),('C',200,2))]*6
        model=self.models(a,b,Filter(frozenset({(6,2,'C'),(6,4,'C')})))
        self.assertEqual(self.compare_rows(model,[(0,'G',200),(1,'C',200)])[-1],2)
        self.assertEqual(self.compare_rows(model,[(0,'H',200),(1,'C',200)])[-1],4)

    def test_starts_and_overlap(self):
        a=[[('R',200,5),('R',409,2),('C',200,3)]*50]*6
        model=self.models(a,a)
        self.compare_rows(model,[(n,op,status) for n,(op,status,_) in enumerate(a[0])])
        s=model[1].stream()
        with self.assertRaises(ValueError):
            s.issue(0,'GET','O')
        s.issue(0,'GET','R')
        with self.assertRaises(ValueError):
            s.issue(1,'GET','R')
        s.finish(200)
        with self.assertRaises(ValueError):
            s.issue(0,'GET','R')

    def test_different_training_data(self):
        a=[[('R',200,2)]*14]
        ref,_=self.models(a,a)
        with self.assertRaises(ValueError):
            DualSuffix.from_adjacent(a,[[('R',200,3)]*14],ref)
        with self.assertRaises(ValueError):
            DualSuffix.from_adjacent(a,a,None)

    def test_empty(self):
        pair=self.models([],[])
        self.assertEqual(self.compare_rows(pair,[(0,'D',200),(1,'O',None)]),[63,63])
