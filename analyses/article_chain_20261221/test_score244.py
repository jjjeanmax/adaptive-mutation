"""Agreement, paired clocks and real limits of the delivery experiment."""
from collections import Counter, defaultdict
import json
from types import SimpleNamespace
import unittest

import latency244 as d
import score244 as s
from score243f import passes


class Delivery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = json.loads(s.OUT.read_bytes())
        cls.diag = json.loads(d.OUT.read_bytes())

    def test_pins(self):
        digest = s.h.old.a.c.digest
        self.assertEqual(self.saved['program'],digest(s.Path(s.__file__)))
        self.assertEqual(self.saved['records'],digest(s.h.OUT))
        self.assertEqual(self.saved['meta']['pins'],s.h.pins())
        self.assertEqual(self.diag['scores'],digest(s.OUT))
        self.assertEqual(self.diag['records'],s.LOCK)
        self.assertIsNone(self.saved['meta']['corporate'])
        self.assertIsNone(self.saved['meta']['original_delivery'])

    def test_no_owner_on_disagreement(self):
        total = defaultdict(Counter)
        for k,(n,lost,_) in self.saved['meta']['verified'].items():
            total[k.split('/')[1]].update(n=n,lost=lost)
        self.assertEqual({k:(c['n'],c['lost']) for k,c in total.items()},
                         dict(control=(12176,0),independent=(12176,2432),
                              common=(12176,12008)))

    def test_equal_times_do_not_count(self):
        out = defaultdict(Counter)
        s.archive_clock([(1,1),(2,3)], [(3,0,1,None)], [(1,),(8,)], out)
        self.assertEqual(out['all']['correct'],1)
        self.assertEqual(out['all']['one'],1)
        self.assertEqual(out['all']['matched_with_room'],0)
        for c in self.saved['paired'].values():
            self.assertEqual([c['all'][k] for k in ('neither','one','both')],[446,75,3])
            self.assertEqual((c['q3']['correct'],c['q3']['n']),(0,3))

    def test_replay(self):
        self.assertEqual(len(self.saved['totals']),16)
        for k,t in self.saved['totals'].items():
            runs = self.saved['runs'][k]
            full = [i for i,x in enumerate(runs) if all(p.get('n',0) for p in x['phases'])]
            self.assertEqual(full,[4,5,10,11])
            self.assertEqual(t['full_passed'],sum(passes(runs[i]['phases']) for i in full))
            self.assertEqual(t['passed'],passes(t['phases']))
            self.assertEqual(sum(p['n'] for p in t['phases']),6088)
            diag = self.diag['summaries'][k]
            self.assertEqual(sum(diag['counts'].values()),6088)
            self.assertEqual(diag['counts']['correct'],t['stats']['total']['strict'])
            for p,ideal in zip(t['phases'],diag['free_after_send'],strict=True):
                self.assertTrue(p['strict']<=ideal<=p['correct'])
            if '/4096/' in k and k.endswith('direct'):
                self.assertLess(sum(diag['free_after_send']),sum((4*p['n']+4)//5 for p in t['phases']))

    def test_equal_deadline_fails(self):
        def limit(send=3, read=4, own=6, cutoff=5, done=7, bit=1):
            return d.earliest(SimpleNamespace(sent=send),read,
                              SimpleNamespace(sent_main=1,used=own,done=done),cutoff,bit)
        self.assertTrue(limit())
        for kw in (dict(send=5),dict(read=5),dict(own=4),dict(done=s.g.LIMIT),dict(bit=2)):
            self.assertFalse(limit(**kw))

    def test_failed_runs(self):
        for repeat,i,n,hit in [(0,4,47,37),(1,5,32,25)]:
            k = f'both_bursts/65536/{repeat}/direct'
            t = self.saved['totals'][k]
            self.assertTrue(t['passed'])
            self.assertEqual(t['full_passed'],3)
            phases = self.saved['runs'][k][i]['phases']
            p = phases[3]
            self.assertEqual((p['n'],p['strict'],p['correct']),(n,hit,hit+1))
            self.assertFalse(passes(phases))
            self.assertTrue(passes(phases[:3]+[dict(p,strict=hit+1)]+phases[4:]))
            miss, = self.diag['summaries'][k]['q3_misses_failed_full']
            self.assertEqual((miss['run'],miss['cause']),(i,'miss'))
            self.assertLessEqual(miss['last_probe'],miss['published'])
            self.assertLess(miss['published'],min(miss['used'],miss['limit']))


if __name__=='__main__':
    unittest.main()
