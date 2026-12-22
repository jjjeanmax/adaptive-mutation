"""Counterexamples and independent checks of the retrospective bounds."""
from itertools import product
import unittest

if __package__:
    from . import sensitivity as s, verify as v
else:
    import sensitivity as s, verify as v


class Tests(unittest.TestCase):
    def test_exact_cost(self):
        for groups in [[],[(1,1)]*10+[(2,1)]*2,[(1,3),(4,2),(2,3)]]:
            feasible = [(sum(x*i for (x,y),i in zip(groups,bits)),
                         sum(y*i for (x,y),i in zip(groups,bits)))
                        for bits in product((0,1),repeat=len(groups))]
            for t in range(sum(x for x,y in groups)+1):
                self.assertEqual(s.best(groups,t), min(c for h,c in feasible if h>=t))

    def test_one_missing_cannot_create_a_new_link(self):
        data,frozen = v.read(v.ROOT/'measured')
        for j,p in enumerate(data['predictions']):
            original = p['answer']
            ident = {k:p[k] for k in ('session','version','tasks','ops')}
            source,worker,audit = data['calls'][j*5:j*5+3]
            result = s.recover(ident,source,worker,audit,p['tick_ns'])
            names = [x['seen'] for x in worker['reply']['views']]
            if all(names):
                self.assertEqual(result,original)
            else:
                self.assertEqual(result[names.index([])],original[names.index([])])
                self.assertEqual(sum(bool(x['directions']) for x in result),1)
                self.assertFalse(any(x['automatic_defender_action_authorized'] for x in result))

    def test_no_negative_from_unknown(self):
        data,_ = v.read(v.ROOT/'measured')
        p = data['predictions'][-1]
        source,worker,audit = data['calls'][-5:-2]
        ident = {k:p[k] for k in ('session','version','tasks','ops')}
        for r in (worker,audit):
            for view in r['reply']['views']:
                view['seen'] = []
        for x in s.recover(ident,source,worker,audit,p['tick_ns']):
            self.assertEqual(x['directions'],[])
            self.assertEqual(len(x['phases']['joint']),2)
        worker['reply']['views'][0]['seen'] = ['untrusted']
        self.assertEqual(s.recover(ident,source,worker,audit,p['tick_ns']),[s.o.blank(),s.o.blank()])


if __name__=='__main__':
    unittest.main()
