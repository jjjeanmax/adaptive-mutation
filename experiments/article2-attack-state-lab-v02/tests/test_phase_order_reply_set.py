from itertools import product
from unittest import TestCase
from phase_order_prior_reply import History,Posterior
from phase_order_reply_set import RobustHistory,INITIAL,advance,envelope
from phase_order_scope import Evidence,Relation


class Source:
    @staticmethod
    def strength(x,omit=None):
        return x


R=Relation(None,None,None)
ROW=Evidence((0,),(0,),False,False,False,True,R,R,())


class Completion(TestCase):
    def setUp(self):
        self.model=Posterior('joint')
        for _ in range(64):
            for x in range(4):
                s=advance([INITIAL],x,False)
                self.model.teach(ROW,next(iter(s)),x>=2)
        self.model.freeze()

    def test_exact(self):
        for seq in product((None,0,1,2,3),repeat=4):
            observed=frozenset((INITIAL,))
            for j,x in enumerate(seq):
                observed=advance(observed,x,bool(j%2))
            truth=set()
            for path in product(*(range(4) if v is None else (v,) for v in seq)):
                h=History(Source())
                for j,v in enumerate(path,1):
                    h.start(j)
                    h.finish(j,v,bool((j-1)%2))
                truth.add(h.state)
            self.assertEqual(observed,truth)
            outcomes={self.model.predict(ROW,t)[2] for t in truth}
            label=envelope(observed,self.model,ROW).label
            self.assertEqual(label,next(iter(outcomes)) if len(outcomes)==1 else None)

    def test_missing_is_not_zero(self):
        for value,expected in ((0,False),(3,True),(None,None)):
            h=RobustHistory(Source(),self.model)
            h.begin(1,ROW)
            h.close(1,value)
            self.assertIs(h.begin(2,ROW).label,expected)

    def test_no_late_rewrite(self):
        h=RobustHistory(Source(),self.model)
        out=h.begin(1,ROW)
        with self.assertRaises(ValueError):
            h.begin(2,ROW)
        h.close(1,None)
        self.assertEqual(out.alternatives,1)
        with self.assertRaises(ValueError):
            h.close(1,2)
        self.assertEqual(h.begin(2,ROW).alternatives,4)

    def test_bound(self):
        states=frozenset((INITIAL,))
        for _ in range(1000):
            states=advance(states,None,False)
            self.assertLessEqual(len(states),4*5*4)
        for v in (False,-1,4,0.5):
            with self.assertRaises(ValueError):
                advance(states,v,False)
