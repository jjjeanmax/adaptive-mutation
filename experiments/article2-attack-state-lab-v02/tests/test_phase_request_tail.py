import random
import unittest

from phase_request_front import Boundary, m, _KEYS
from phase_request_tail import Tail


class TailCheck(unittest.TestCase):
    def test_incomplete_aggregate(self):
        for label in range(6):
            a = [[('R',200,1),('C',200,3)]]*65
            b = [[('G',200,2),('X',200,label)]]*2
            s = Tail(a,b,limit=0).stream()
            s.issue('GET','G')
            s.finish(200)
            self.assertEqual(s.issue('GET',None), self._example(a,b))

    def _example(self,a,b):
        x = Boundary(a,b).stream()
        x.issue('GET','G')
        x.finish(200)
        return x.issue('GET',None)

    def test_no_evidence(self):
        self.assertEqual(Tail([],[]).stream().prepare(), ((63,63),)*10)

    def test_single_line_is_one(self):
        a = [[('R',200,1),('C',200,3)]]*65
        b = [[('G',200,2),('C',200,0)]*2]
        # A separate cohort also adds its own leader before the rare rule.
        for first,second,expected in [(a+b,[],(8,8)),(a,b,(9,9))]:
            s = Tail(first,second,limit=0).stream()
            s.record('GET','G',200)
            self.assertEqual(s.issue('GET','C'),expected)

    def test_unseen_subset(self):
        a = [[('G',200,1),('C',200,3)]]*13 + [[('X',401,0),('C',401,0)]]*14
        s = Tail(a,[],limit=0).stream()
        s.issue('GET',None)
        s.finish(None,confirmed=3)
        self.assertEqual(s.issue('GET','C'),(8,8))

    def test_every_column(self):
        rng = random.Random(12)
        a,b = ([[ (rng.choice(m.OPS),rng.choice([200,401,404]),rng.randrange(6))
                  for _ in range(70)] for j in range(32)] for _ in range(2))
        plain = Boundary(a,b)
        fast = Tail(a,b,limit=0)
        s = fast.stream()
        for i in range(160):
            method = rng.choice(('GET','POST'))
            op = rng.choice(('G','C','X',None) if method=='GET' else ('O','J',None))
            s.record(method,op,rng.choice([200,401,None]))
            predicted = s.prepare()
            self.assertEqual(predicted,tuple(plain.guard.lookup(g,s._history) for g in _KEYS))
            if i%50==0:
                fast.guard.cache_clear()
