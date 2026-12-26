"""Checks on the joint receipt and recorded results, without private inputs."""
import unittest
from copy import deepcopy
from collections import Counter

import score174 as s


def packet(word, present=1):
    return ('meta', [[*range(10),word,present]])


class Receipt(unittest.TestCase):
    def test_one_stamp_for_three_values(self):
        triple = s.separate(packet(32 | 3 << 6 | 7 << 12))
        for (meta,rows),value in zip(triple,(32,3,7),strict=True):
            self.assertEqual(meta,'meta')
            self.assertEqual(rows,[[*range(10),value,1]])

    def test_missing_is_joint_and_distinct_from_unknown(self):
        for present in (0,1):
            values = s.separate(packet((1<<18)-1,present))
            self.assertEqual([x[1][0][-2:] for x in values],[[63,present]]*3)

    def test_reject_partial_word_or_missing_with_value(self):
        for word,present in ((1,1),(65,1),(4097,1),(4160,1),(1<<18,1),
                             (4161,0),(4161,2),(-1,1),(4161.0,1)):
            with self.assertRaises(ValueError):
                s.separate(packet(word,present))

    def test_crossed_outcomes(self):
        cell = Counter()
        for x,y in [(1,1),(0,1),(1,0),(1,0),(0,0)]:
            s.compare(cell,x,y)
        self.assertEqual(cell,dict(n=5,both=1,gain=1,loss=2,neither=1))

    def test_strict_sampling_boundaries(self):
        row = [0,100,200,300,400,0,0,500,0,0,32,1]
        self.assertEqual(s.outcomes(row,5,300,200)[:4],(True,True,False,False))
        self.assertFalse(any(s.outcomes(row,4,300,200)))
        row[1] = 200
        self.assertFalse(any(s.outcomes(row,5,300,200)))


class Recorded(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = s.read('score174')

    def test_sources_and_denominators(self):
        for name,value in [('times174',s.TIME),('score173',s.QUALITY)]:
            self.assertEqual(s.digest(s.HERE/(name+'.json')),value)
        self.assertEqual(self.doc['n'],182640)
        self.assertIsNone(self.doc['corporate_validation'])
        self.assertEqual(s.checks(self.doc),self.doc['criteria'])
        self.assertFalse(any(cell['absolute'] for cell in self.doc['criteria'].values()))

    def test_receipt_identity_and_nested_tests(self):
        d = self.doc
        for key,row in d['scores'].items():
            scope,size,kind,phase = key.split('/')
            self.assertEqual(row['issue_right'],row['missing_correct']+row['correct'])
            self.assertEqual(row['n'],sum(v for k,v in row.items() if k.startswith('cause_')))
            if kind in s.PROJECT[2:]:
                ref = d['scores'][f'{scope}/{size}/base/{phase}']
                self.assertEqual(row['present'],ref['present'])
                self.assertEqual(row['n'],ref['n'])
        for field in ('own','joint'):
            for cell in d[field].values():
                for suffix in ('','_u100'):
                    for a,b in [('both','primary'),('both','second'),('primary','live'),
                                ('second','live'),('leave_primary','primary'),('leave','live')]:
                        self.assertLessEqual(cell[a+suffix],cell[b+suffix])
                        self.assertLessEqual(cell[a+'_u100'],cell[a])
                self.assertLessEqual(cell['live'],cell['n'])

    def test_all_paired_counts(self):
        for key,row in self.doc['changes'].items():
            mode,n,arms,measure,group = key.split('/')
            x,y = arms.split('-')
            field = 'joint' if group=='pairs' else 'own'
            phase = 'all' if group=='pairs' else group
            a,b = (self.doc[field][f'{mode}/{n}/{k}/{phase}'] for k in (x,y))
            self.assertEqual(a['n'],b['n'])
            self.assertEqual(row['n'],a['n'])
            self.assertEqual(row['both']+row['gain']+row['loss']+row['neither'],row['n'])
            self.assertEqual(row['both']+row['loss'],a[measure])
            self.assertEqual(row['both']+row['gain'],b[measure])

    def test_loss_recovery_and_gates(self):
        for mode,delta,pairs in [('single',[0,13,3,6,1,2],3),('bursts',[0,9,5,2,0,2],1)]:
            group = mode+'/256/'
            values = self.doc['criteria']
            cell = values[group+'missing_only']
            self.assertEqual((cell['delta'],cell['pair'],cell['relative']),(delta,pairs,True))
            self.assertFalse(values[group+'chosen']['relative'])
            self.assertFalse(values[group+'compact']['relative'])
            changes = self.doc['changes'][group+'base-missing_only/primary/all']
            self.assertEqual((changes['gain'],changes['loss']),(sum(delta),0))
            for field in ('new_quiet','new_exclusions'):
                d = deepcopy(self.doc)
                d['scores'][group+'missing_only/all'][field] = 1
                self.assertFalse(s.checks(d)[group+'missing_only']['relative'])


if __name__ == '__main__':
    unittest.main()
