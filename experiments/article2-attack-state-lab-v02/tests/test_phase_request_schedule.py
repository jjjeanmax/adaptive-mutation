"""Time boundary, parity and invalidation checks on inert observations."""
import unittest
from random import Random

from phase_request_schedule import Observer, compile_pair
from phase_request_continuity import Forecast, Observer as Frozen, Recent, choose
from phase_request_recovery import Missing
from phase_request_history import LIMIT
from phase_request_series import Link
from test_phase_request_continuity import tables
from test_phase_request_recurrence import item


LIMITS = (10, 11, 12, 13, 14)


class Schedule(unittest.TestCase):
    def test_expiration_including_equality_and_gaps(self):
        history = (Recent((1,63),'GET',1,5), Recent((1,),'POST',11,14),
                   Recent((1,),'GET',2*LIMIT,2*LIMIT+14))
        for visible in (1, 2, 8, 63):
            for reserve in (1, 2, 4, 8, 16, 32, 63, 24):
                for method in ('GET','POST'):
                    v, fresh, old, spans = compile_pair((visible,reserve),method,history,LIMITS)
                    self.assertEqual(v,visible)
                    for x in history:
                        for t in (x.start+9,x.start+10,x.start+11,x.start+12,x.start+13,
                                  x.start+14,x.end+LIMIT,x.end+LIMIT+1):
                            got = old if any(a<=t<=b for a,b in spans) else fresh
                            self.assertEqual(got,choose(v,reserve,history,t,method,LIMITS))

    def test_prior_activity_blocks_quiet(self):
        history = (Recent((1,63),'GET',1,5),Recent((1,8),'GET',1,5))
        self.assertEqual(compile_pair((1,63),'GET',history,LIMITS)[1],Forecast())

    def test_two_lineages_and_switch(self):
        engines = [k(*tables(),LIMITS,prepared=b) for k,b in
                   ((Frozen,False),(Frozen,True),(Observer,True),(Observer,False))]
        rng = Random(172)
        names = ['left','right']
        for j in range(1,201):
            calls, links = [], []
            for side in ([0,1] if j%3==0 else [j%2]):
                key = names[side]
                after = 'k'+str(side)+'_'+str(j) if j%7==0 else key
                names[side] = after
                for a in range(1+int(j%9==0)):
                    request = f'r{j}_{side}_{a}'
                    q = item(request,rng.randrange(4),rng.randrange(8),
                             rng.choice(('GET','POST')),key)
                    calls.append(Missing(request,key) if rng.random()<.2 else q)
                    links.append(Link(request,after if a==0 else key))
            answers = [o.begin(5*j,tuple(calls),complete=True) for o in engines]
            for out in answers[1:]:
                self.assertEqual(answers[0],out)
            for o in engines:
                self.assertTrue(o.finish(tuple(reversed(links))))
                self.assertEqual(o.recent,engines[0].recent)
                self.assertFalse(o.votes)

    def test_stop_discards_schedule(self):
        o = Observer(*tables(),LIMITS)
        o.begin(1,(item(1),),complete=True)
        self.assertTrue(o.finish((Link('1','a'),)))
        self.assertTrue(o.ready)
        self.assertEqual(o.begin(2,(item(1),),complete=True),(Forecast(),))
        self.assertFalse(o.valid or o.ready or o.votes or o.recent)
        self.assertEqual(o.begin(3,(item(2),),complete=True),(Forecast(),))

    def test_bad_link_cannot_extend_history(self):
        o = Observer(*tables(),LIMITS)
        o.begin(1,(item(1),),complete=True)
        self.assertFalse(o.finish((Link('other','a'),)))
        self.assertFalse(o.valid or o.ready or o.recent)


if __name__ == '__main__':
    unittest.main()
