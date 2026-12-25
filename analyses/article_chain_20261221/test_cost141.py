import unittest

import cost141 as c


class CompleteCost(unittest.TestCase):
    def test_paired(self):
        x = c.read('cost141')
        self.assertEqual(x['trace'],c.digest(c.HERE/'cost141_trace.json'))
        self.assertEqual(x['trace'],'6b614636989c39cffa33bd312f41f8d8958975268aef0e5f9364e066d2cfde59')
        ref = c.read('stream141')['totals']
        for k,r in x['groups'].items():
            size,mode,kind,tag = k.split('/')
            self.assertLessEqual(r['timely'],r['right'])
            self.assertEqual(r['both'],r['timely']*5>=r['n']*4 and r['excluded']*20<=r['n'])
            for col in ('n','right','excluded','ambiguous'):
                self.assertEqual(r[col],ref[f'{mode}/{tag}/{kind}'][col])
        self.assertEqual(sum(r['ready']['n'] for r in x['ns'].values()),48704)

    def test_original_clocks(self):
        x = c.read('edge141')['by_phase']
        self.assertEqual(x['all']['eligible']+x['all']['same_return'],6088)
        self.assertEqual(x['all']['n'],sum(x['q'+str(q)]['n'] for q in range(6)))
        for row in x.values():
            self.assertLessEqual(row['correct_with_slack'],row['eligible'])
            self.assertLessEqual(row['excluded_at_edge'],row['excluded'])
