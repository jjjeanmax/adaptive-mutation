"""Permutations of inert observations and strict clock boundaries."""
import unittest
from random import Random

from phase_request_corroboration import (Observer, Trace, Forecast, UNKNOWN, absent,
     support, schedule, corroborate, LIMIT, ALL)
from phase_request_continuity import choose, Recent
from phase_request_bridge import Record
from phase_request_series import Link
from phase_request_recovery import Missing
from test_phase_request_continuity import tables
from test_phase_request_recurrence import item


LIMITS = (1000,1001,1002,1003,1004)


def history(bit, n, margin=0):
    h = Trace()
    for j in range(n):
        h = h.append(Record(item(j).query,10+10*j,bit,False,margin))
    return h


class TestEvidence(unittest.TestCase):
    def test_strict_boundaries(self):
        for i in range(1,6):
            bit = 1<<i
            h = history(bit,3,2)
            w = support([h],LIMITS,2)
            for t in (30,32,33,757,758,759,760,761,762):
                expect = t>32 and (t-10+2)*4 < 3*LIMITS[i-1]
                self.assertEqual(absent(w,t),Forecast(ALL,ALL,bit) if expect else UNKNOWN)
            self.assertEqual(absent(support([h],LIMITS,0),30+LIMIT),UNKNOWN)

    def test_current_or_three(self):
        for bit in (1,2,4,8,16,32):
            h = history(bit,2)
            w = support([h],LIMITS,0)
            self.assertEqual(absent(w,40),UNKNOWN)
            for candidate in (ALL,bit,4|8,1,16):
                for method in ('GET','POST'):
                    v = corroborate(ALL,candidate,w,40,method)
                    self.assertEqual(v,bit if method=='GET' and bit!=1 and candidate==bit else ALL)
                    self.assertEqual(corroborate(17,candidate,w,40,method),17)
            self.assertEqual(absent(support([history(bit,3)],LIMITS,0),40).chosen,bit)

    def test_conflict(self):
        a,b = history(4,3),history(8,3)
        for group in ((a,b),(b,a),(b,b._replace(method='POST')),(b,b._replace(at=900))):
            self.assertIsNone(support(group,LIMITS,0))
        self.assertEqual(absent(support([a,history(4,2)],LIMITS,0),40),UNKNOWN)
        for value in (a.append(Record(item(4).query,40,4,True)),
                      a.append(Record(item(4).query,30,4,False))):
            self.assertIsNone(support([value],LIMITS,0))

    def test_compiled_expiry_agrees(self):
        for candidate in (ALL,1,2,8):
            for reserve in (1,2,4,8,16,32,25,ALL):
                for method in ('GET','POST'):
                    recent = (Recent((1,), 'GET', 8, 63), Recent((1,), 'GET', 55, 90))
                    _,fresh,expired,spans = schedule((candidate,reserve),method,recent,LIMITS)
                    for t in (100,1007,1008,1011,1200,LIMIT+63,LIMIT+64,LIMIT+90,LIMIT+91):
                        exact = choose(candidate,reserve,recent,t,method,LIMITS).chosen
                        compiled = expired if any(a<=t<=b for a,b in spans) else fresh
                        self.assertEqual(exact,compiled.base)

    def test_chain_rotation_and_invalid_alias(self):
        obs = Observer(*tables(),LIMITS)
        self.assertEqual(obs.begin(1,(Missing('m','a'),),complete=True),(UNKNOWN,))
        self.assertTrue(obs.finish((Link('m','b'),)))
        self.assertEqual(set(obs.windows171),{'b'})
        self.assertEqual(obs.begin(3,(Missing('n','a'),),complete=True),(UNKNOWN,))
        self.assertFalse(obs.valid)
        self.assertFalse(obs.windows171 or obs.traces or obs.current or obs.votes)
        self.assertEqual(obs.begin(4,(item(3),),complete=True),(UNKNOWN,))

    def test_never_use_same_group_or_inferred_votes(self):
        obs = Observer(*tables(),LIMITS)
        obs.traces['a'] = frozenset((history(8,3),))
        obs.windows171['a'] = support(obs.traces['a'],LIMITS,0)
        self.assertEqual(obs.begin(45,(Missing('1','a'),Missing('2','a')),complete=True),
                         (Forecast(ALL,ALL,8),)*2)
        self.assertTrue(obs.finish((Link('2','a'),Link('1','a'))))
        self.assertEqual(obs.begin(50,(Missing('3','a'),),complete=True),(UNKNOWN,))

    def test_reference_path(self):
        for margin in (0,10,101):
            engines = [Observer(*tables(),LIMITS,uncertainty_ns=margin,prepared=b)
                       for b in (True,False)]
            rng = Random(171)
            for j in range(1,90):
                before,after = 'k'+str(j//5),'k'+str((j+1)//5)
                calls,links = [],[]
                for i in range(1+(j%8==0)):
                    key = str(10*j+i)
                    v = item(key,rng.randrange(3),rng.randrange(6),rng.choice(('GET','POST')),before)
                    calls.append(Missing(key,before) if rng.random()<.2 else v)
                    links.append(Link(key,after if i==0 else before))
                first,second = [o.begin(j*213,tuple(calls),complete=True) for o in engines]
                self.assertEqual(first,second)
                for o in engines:
                    self.assertTrue(o.finish(tuple(links)))
                self.assertEqual(engines[0].traces,engines[1].traces)
        with self.assertRaises(ValueError):
            Observer(*tables(),LIMITS,uncertainty_ns=True)


if __name__=='__main__':
    unittest.main()
