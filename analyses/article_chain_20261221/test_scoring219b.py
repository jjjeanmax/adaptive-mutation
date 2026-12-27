"""Audit the recorded round trip and the paired comparisons without source logs."""
import unittest
from itertools import permutations

import score219b as s


class ConcurrentTests(unittest.TestCase):
    def test_orders_and_wire_roles(self):
        for j in range(24):
            self.assertEqual({s.trial.order(j,g) for g in range(6)},set(permutations(s.ARMS)))
        import live219 as old
        for arm,slot in s.trial.WIRE.items():
            self.assertIn(old.ARMS[slot],old.EARLY)
            self.assertEqual(arm in s.ACTIVE,old.ARMS[slot] in old.ACTIVE)

    def test_times_and_rejections(self):
        ctl = [1,1,1,1,2,3,7,4,5,6,9,10,13,14,0,0]
        good = [1,4,6,15,2,3,7,4,5,6,9,10,13,14,1,1]
        for event in (2,3):
            missing = [*good[:-2],event,0]
            block = s.parse(ctl+good+missing,0,0)['distinct']
            self.assertFalse(s.state(block,12,8,True)['correct'])
        for index,v in [(7,1),(9,10),(10,5),(11,6),(5,8),(14,0),(14,2),(15,0)]:
            bad = good.copy()
            bad[index] = v
            with self.assertRaises(ValueError):
                s.parse(ctl+good+bad,0,0)
        with self.assertRaises(ValueError):
            s.parse(ctl+good+good[:-1],0,0)

    def test_observed_use_and_ledger(self):
        self.assertEqual(s.digest(s.HERE/'live219b.json'),s.PIN)
        rows = s.p.c.read('live219b')
        self.assertEqual(rows['pins'],s.trial.pins())
        total = 0
        for j in range(24):
            key = f'r08b/{s.v.MODES[j%2]}/{j//2}/pair'
            sample = rows['records'].pop(key)
            self.assertEqual(len(set(sample['emitted'].values())),1)
            for arm,buckets in sample['ledger'].items():
                n = sum(row[0] for row in buckets.values())
                masks = s.metrics.old.unpack({'masks':sample['applied'][arm]},n)
                self.assertEqual(buckets,s.metrics.ledger(masks,s.SIZE))
            for g,row in enumerate(s.t.unpack(sample['trace'])):
                s.parse(row,j,g)
                total += 1
        self.assertEqual(total,10240)
        self.assertFalse(rows['records'])

    def test_complete_comparison(self):
        frozen = s.p.c.read('score219b')
        self.assertEqual(frozen['score'],s.digest(s.HERE/'score219b.py'))
        for key,data in frozen['summary'].items():
            mode,arm = key.split('/')
            for tag in ('all','distinct','shared','solo','q0','q1','q2','q3','q4','q5'):
                row = data[tag]
                counts = [v['rows'][arm][tag] for k,v in frozen['runs'].items()
                          if k.split('/')[1]==mode and tag in v['rows'][arm]]
                for col in ('n','correct','issued_correct','issued_in_time','strict','common'):
                    self.assertEqual(sum(r[col] for r in counts),row[col])
                    if tag=='all':
                        self.assertEqual(sum(data[g][col] for g in ('distinct','shared','solo')),row[col])
                self.assertLessEqual(row['common'],row['issued_in_time'])
                self.assertLessEqual(row['issued_in_time'],row['issued_correct'])
            if arm=='distinct':
                base = frozen['summary'][mode+'/hint']
                passed = (data['all']['common']>=base['all']['common']
                          and all(data['distinct'][k]>base['distinct'][k]
                                  for k in ('issued_in_time','correct','common'))
                          and all(20*data[f'q{i}']['excluded']<=data[f'q{i}']['n'] for i in range(6)))
                self.assertEqual(passed,frozen['criteria'][key])
