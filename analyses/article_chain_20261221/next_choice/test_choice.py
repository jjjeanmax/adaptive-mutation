from copy import deepcopy
from random import Random
import unittest

import guest
from observer import ALL, RANKS, accepts, estimate, estimate_view


def frame(w, target=0):
    return [guest.choices(target,w,r) for r in (8,8,8,2,4,6)]


def packet():
    scope = dict(session='s',tasks=['a','b'],ops=['x','y'],version=1)
    views = [dict(task=t, op=o, expected=0, result=['lookup',77],probes=frame(w))
             for t,o,w in zip('ab','xy',(2,6))]
    rows = []
    for i,role in enumerate(('source','worker','audit')):
        request = dict(scope,nonce=role)
        response = dict(request, **(dict(expected=[0,0]) if not i else dict(views=deepcopy(views))))
        if i==1:
            request['expected'] = [0,0]
        rows.append(dict(peer=role,request=request,reply=response,sent_ns=2*i,arrived_ns=2*i+1))
    return [scope,*rows,6]


class Choice(unittest.TestCase):
    def test_domain_and_pairs(self):
        plan = list(guest.schedule(Random(17)))
        self.assertEqual(len(plan),1200)
        for block in range(1,7):
            rows = [p for p in plan if p['condition']==block]
            for side in (0,1):
                pairs = {tuple(zip(p['modes'],p['extra'])) for p in rows[side::2]}
                self.assertEqual(len(pairs),100)

    def test_all_weights_and_forecast(self):
        for target in (0,1):
            for w in range(1,8):
                out = estimate_view(target,['grant',1],frame(w,target))
                self.assertEqual(out['phases']['robust'],['q0','q2'])
                weights = [x for x in range(1,8) if frame(x,target)==frame(w,target)]
                for r,(n,d) in zip(RANKS,out['risk']['full'],strict=True):
                    self.assertEqual(d,len(weights))
                    self.assertEqual(n,sum(guest.choices(target,x,r)!=target for x in weights))
                    self.assertEqual(accepts(out,r)['full'],2*n<d)

    def test_lost_probe_and_inconsistent_control(self):
        p = frame(6)
        p[4] = None
        out = estimate_view(0,['retain',21],p)
        self.assertEqual(out['phases']['one'],['q0','q5'])
        p[2] = 1
        with self.assertRaises(ValueError):
            estimate_view(0,['retain',21],p)

    def test_late_crossed_or_divergent(self):
        x = packet()
        self.assertEqual([o['phases']['full'] for o in estimate(*x)],[['q0'],['q3']])
        for i in (0,1):
            y = deepcopy(x)
            y[3]['reply']['views'][i]['probes'][4] ^= 1
            a = estimate(*y)
            self.assertFalse(a[i]['valid'])
            self.assertTrue(a[1-i]['valid'])
        y = deepcopy(x)
        y[-1] -= 1
        self.assertTrue(all(not o['valid'] for o in estimate(*y)))
        x[2]['reply']['views'].reverse()
        for o in estimate(*x):
            self.assertEqual(o['phases']['full'],ALL)
            self.assertFalse(any(accepts(o,7).values()))
