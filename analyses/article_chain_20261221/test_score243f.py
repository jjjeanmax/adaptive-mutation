"""Clock edges, exact denominators, and consistency of saved aggregates."""
import json
from types import SimpleNamespace
import unittest

import score243f as s


class Timing(unittest.TestCase):
    def row(self, **kw):
        base = dict(selected=7, used=8, done=9, hit=1, main=2, sent_main=2)
        return SimpleNamespace(**(base | kw))

    def test_strict_edges(self):
        self.assertEqual(s.cell(self.row(),1,8)['strict'],1)
        for kw in (dict(selected=8),dict(hit=0),dict(done=s.g.LIMIT),dict(selected=-1)):
            self.assertEqual(s.cell(self.row(**kw),1,10)['own'],0)
        tied = s.cell(self.row(),1,7)
        self.assertEqual((tied['own'],tied['strict']),(1,0))

    def test_unknown(self):
        miss = s.cell(self.row(main=63,sent_main=1,hit=0,selected=-1),1,10)
        self.assertEqual([miss[k] for k in ('n','missed','excluded','used_excluded','strict')],
                         [1,1,1,0,0])

    def test_phase_veto(self):
        base = dict(n=20,strict=16,excluded=1,used_excluded=1)
        self.assertTrue(s.passes([base]*6))
        for kw in (dict(strict=15),dict(n=0),dict(excluded=2),dict(used_excluded=2)):
            self.assertFalse(s.passes([base]*5+[base | kw]))
        self.assertFalse(s.passes([base]*5))

    def test_median(self):
        self.assertEqual(s.median2([4,1,5,3]),7)
        self.assertEqual(s.median2([8,1,5]),10)

    def test_seal(self):
        self.assertEqual(s.h.old.a.c.digest(s.h.OUT),s.LOCK)
        obj = json.loads(s.OUT.read_bytes())
        self.assertEqual(obj['program'],s.h.old.a.c.digest(s.Path(s.__file__)))
        self.assertEqual(obj['meta']['pins'],s.h.pins())
        self.assertEqual(obj['records'],s.LOCK)

    def test_aggregate(self):
        obj = json.loads(s.OUT.read_bytes())
        prior = json.loads(s.r.OUT.read_bytes())['totals']
        self.assertEqual(len(obj['totals']),16)
        for key,data in obj['totals'].items():
            ref = prior[key.split('/')[0]+'/reset']['phases']
            total = data['stats']['total']
            for field,value in total.items():
                self.assertEqual(sum(r['stats']['total'][field] for r in obj['runs'][key]),value)
                self.assertEqual(sum(p[field] for p in data['phases']),value)
            for x,y in zip(data['phases'],ref,strict=True):
                self.assertEqual((x['n'],x['correct'],x['excluded']),
                                 (y['n'],y['linked'],y['excluded']))
                self.assertTrue(x['strict']<=x['own']<=x['correct'])
            self.assertEqual(data['stats']['boundary']['n'],17)
            self.assertEqual(data['stats']['following']['n'],14)
            self.assertEqual(data['stats']['pairs']['n'],524)
            self.assertFalse(data['passed'])
            self.assertEqual(data['full_passed'],0)
        self.assertEqual(sum(obj['gains'].values()),5)
        self.assertFalse(obj['stable'])


if __name__=='__main__':
    unittest.main()
