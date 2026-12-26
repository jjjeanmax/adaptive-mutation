import unittest

import score175 as s
from collections import Counter


def arm(present=1):
    return [100,100,300,0,0,1000,1000,100],[[400,500,600,700,800,800,800,900,
                                               900,1000,2 if present else 63,present]]


class Receipt(unittest.TestCase):
    def test_publication_before_first_copy(self):
        s.validate_early((200,300,[2]),arm(),[2])
        for before in ((200,300,[1]), (0,100,[2]), (350,400,[2]),
                       (200,500,[2]), (200,300,[]), (200,300,[True])):
            with self.assertRaises(ValueError):
                s.validate_early(before,arm(),[2])

    def test_miss_may_not_cancel_second_read(self):
        s.validate_early((200,300,[0]),arm(),[2])
        with self.assertRaises(ValueError):
            s.validate_early((200,300,[2]),arm(0),[2])

    def test_two_distinct_deadlines(self):
        for limit in (300,400,700):
            out = Counter()
            row = arm()[1][0]
            s.early_metrics(out,(200,300,[2]),0,row,limit,1,600<limit)
            self.assertEqual(out['correct'],int(limit>300))
            self.assertEqual(out['confirmed'],int(limit>600))


class Results(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = s.read('score175')

    def test_unchanged_rules(self):
        d = self.doc
        self.assertEqual(s.digest(s.HERE/'times175.json'),s.TIME)
        self.assertEqual(d['time'],s.TIME)
        self.assertEqual(d['n'],255696)
        self.assertIsNone(d['corporate_validation'])
        self.assertEqual(d['criteria'],s.criteria(d['scores'],d['joint'],d['gaps']))
        self.assertFalse(any(c['absolute'] for c in d['criteria'].values()))

    def test_delivery_paths_and_pairs(self):
        d = self.doc
        for scope,v in d['early'].items():
            condition,size,phase = scope.split('/')
            ref = d['scores'][f'{condition}/{size}/early/{phase}']
            self.assertEqual(v['n'],sum(v.get('state_'+a,0) for a in ('00','10','01','11')))
            self.assertEqual(v.get('state_10',0),0)
            self.assertEqual(v.get('state_11',0)+v.get('state_01',0),ref['present'])
            self.assertEqual(v['correct'],v['confirmed']+sum(n for k,n in v.items() if k.startswith('late_')))
            self.assertLessEqual(v['confirmed'],ref['primary'])
            self.assertLessEqual(v['strict_confirmed'],v['confirmed'])
        for key,row in d['delta'].items():
            condition,size,arms,phase = key.split('/')
            stat = 'joint' if phase=='pairs' else 'scores'
            group = 'all' if phase=='pairs' else phase
            a,b = (d[stat][f'{condition}/{size}/{name}/{group}'] for name in arms.split('-'))
            self.assertEqual(row['n'],a['n'])
            self.assertEqual(row['gain']-row['loss'],b['primary']-a['primary'])

    def test_primary_cells(self):
        d = self.doc
        for mode,expected in [('single',(2257,1411,1102)),('bursts',(2206,1329,1089))]:
            for arm,correct in zip(('python','direct','early'),expected,strict=True):
                key = mode+'/256/'+arm
                self.assertEqual(d['scores'][key+'/all']['primary'],correct)
                self.assertLessEqual(correct,d['rooms'][key]['right_present'])
                self.assertLessEqual(d['rooms'][key]['right_present'],d['rooms'][key]['primary_possible'])


if __name__=='__main__':
    unittest.main()
