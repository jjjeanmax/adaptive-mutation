import unittest

import bounds219 as b
from bounds219 import s


class TimingTests(unittest.TestCase):
    def setUp(self):
        self.control = [1,1,1,1,2,3,7,9,10,11,9,11,13,14,0,0]
        self.entry_control = [1,1,1,1,2,3,7,4,5,6,9,9,13,14,0,0]
        self.late = [1,4,6,15,2,3,7,9,10,11,9,12,13,14,1,1]
        self.early = [1,4,6,15,2,3,7,4,5,6,9,9,13,14,1,1]

    def rows(self,early):
        return self.control+self.entry_control+self.late+self.early+early

    def test_strict_cutoff_and_ceiling(self):
        good = b.limits(self.early,9,8,6,True)
        self.assertEqual(good['own_hit'],1)
        self.assertEqual(good['common_hit'],0)
        self.assertEqual(good['common_issued_and_bound_no_use'],1)
        tied = b.limits(self.early,9,8,4,True)
        self.assertEqual(tied['common_both_tied'],1)
        self.assertEqual(tied['common_issued_after'],1)
        self.assertEqual(tied['common_both'],0)

    def test_simultaneous_is_never_counted(self):
        for event in (2,3):
            early = [*self.early[:-2],event,0]
            block = s.parse(self.rows(early),0,0)['hint']
            self.assertFalse(s.state(block,12,8,True)['correct'])
            self.assertEqual(s.state(block,12,8,True)['missed_both'],event==3)

    def test_invalid_times_and_state(self):
        for index,v in [(7,1),(9,10),(10,5),(11,6),(5,8),(14,0),(14,2),(15,0)]:
            early = self.early.copy()
            early[index] = v
            with self.assertRaises(ValueError):
                s.parse(self.rows(early),0,0)
        with self.assertRaises(ValueError):
            s.parse(self.rows(self.early)[:-1],0,0)

    def test_independent_ledger_and_groups(self):
        self.assertEqual(s.digest(s.HERE/'live219.json'),s.PIN)
        rows = s.p.c.read('live219')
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

    def test_per_run_aggregation_and_limits(self):
        frozen = s.p.c.read('score219')
        ceilings = s.p.c.read('bounds219')['by_phase']
        self.assertEqual(frozen['score'],s.digest(s.HERE/'score219.py'))
        for key,data in frozen['summary'].items():
            mode,arm = key.split('/')
            for tag in ('all','q0','q1','q2','q3','q4','q5'):
                row = data[tag]
                counts = [v['rows'][arm][tag] for k,v in frozen['runs'].items()
                          if k.split('/')[1]==mode and tag in v['rows'][arm]]
                for col in ('n','correct','issued_correct','excluded','strict','common'):
                    self.assertEqual(sum(r[col] for r in counts),row[col])
                limit = ceilings[key][tag]
                self.assertEqual(limit['correct'],row['issued_correct'])
                self.assertEqual(limit['own_hit'],row['correct'])
                self.assertLessEqual(limit['own_hit'],limit['own_issued'])
                self.assertLessEqual(limit['common_both'],limit['common_issued'])
