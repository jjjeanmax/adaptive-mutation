from itertools import product
from random import Random
import unittest

from phase_request_history import Query, Completion, ALL, features
from phase_request_partial import PartialHistory, completions
from phase_request_run import prior_reads


def vectors(rows,query):
    return {(features(history,query),prior_reads(history,query)) for history in rows}


def full(rows):
    for bits in product((0,1),repeat=sum(b is None for _,_,b in rows)):
        missing = iter(bits)
        yield tuple((v+(next(missing) if b is None else b),o) for v,o,b in rows)


class PartialTest(unittest.TestCase):
    def setUp(self):
        self.q = Query('a','line',0,'POST')
        table = [{(1,):(12,0,0,0,0,0)}]+[{} for _ in range(5)]
        self.h = PartialHistory((table,530000),{})

    def verify(self, rows):
        for verb in ('GET','POST'):
            q = self.q._replace(method=verb)
            self.assertEqual(vectors(full(rows),q),vectors(completions(rows,q),q))

    def test_short(self):
        for n in range(6):
            for series in product((0,2),repeat=n):
                self.verify([(method,i,None) for i,method in enumerate(series)])

    def test_long_read_and_write_runs(self):
        rng = Random(140)
        for width in range(5):
            for _ in range(12):
                missing = rng.sample(range(48),7)
                shape = [rng.choice((0,2)) for _ in range(36-width)]+[0]*12+[2]*width
                rows = [(m,i%11,None if i in missing else rng.randrange(2)) for i,m in enumerate(shape)]
                self.verify(rows)

    def test_count_cap_and_read_run_overlap(self):
        rows = [(0,i,None) for i in range(12)]+[(2,0,None)]
        self.verify(rows)

    def test_bound(self):
        rows = [(2,i,None) for i in range(36)]+[(0,i,None) for i in range(12)]
        self.assertLessEqual(len(list(completions(rows,self.q))),768)

    def test_missing_and_recovery(self):
        self.assertEqual(self.h.infer(1,self.q),(1,ALL,'first'))
        for tick in range(1,7):
            q = self.q._replace(request=str(tick))
            self.h.commit(tick,(Completion(q,'line',500,tick==1),),complete=True)
            out = self.h.infer(tick+1,self.q)
            self.assertEqual(out.guarded,1 if tick<=4 else ALL)
            self.assertEqual(out.possible,1)
        self.h.commit(7,(Completion(self.q,'new',200),),complete=True)
        self.assertEqual(self.h.infer(8,self.q).reason,'invalid')
        self.assertEqual(self.h.infer(8,Query('b','new',0,'POST')).guarded,1)

    def test_gap_is_not_a_hidden_code(self):
        self.h.commit(1,(Completion(self.q,'line',200),),complete=False)
        self.assertEqual(self.h.infer(2,self.q._replace(request='a2')),(ALL,ALL,'invalid'))

    def test_placeholder_is_ignored(self):
        self.h.commit(1,(Completion(self.q,'line',503,False),),complete=True)
        self.assertEqual(list(self.h.rows['line']),[(2,0,None)])
        self.assertEqual(self.h.infer(2,self.q._replace(request='b')).reason,'missing')
