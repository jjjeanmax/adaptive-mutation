from collections import Counter
from itertools import combinations_with_replacement, combinations
import unittest

import boundary145 as b


class BoundaryTests(unittest.TestCase):
    def test_disjoint_and_shared_edits(self):
        # Exhaust all multisets of up to five rows and all allowed changes.
        # Each pair indicates a missed eligible success and an exclusion.
        for n in range(6):
            for rows in combinations_with_replacement(((0,0),(0,1),(1,0),(1,1)),n):
                possible = {}
                for k in range(n+1):
                    for choice in combinations(rows,k):
                        r = sum(x for x,_ in choice)
                        e = sum(y for _,y in choice)
                        for i in range(r+1):
                            for j in range(e+1):
                                possible.setdefault((i,j),k)
                for i in range(n+2):
                    for j in range(n+2):
                        expected = possible.get((i,j))
                        got = b.minimum(n,i,j,sum(x for x,_ in rows),
                                        sum(y for _,y in rows),rows.count((1,1)))
                        self.assertEqual(got,expected,(rows,i,j))

    def test_eligible_exclusion_and_ambiguous_masks(self):
        cell = Counter()
        for mask,timely in ((8,True),(8,False),(24,True),(3,True),(16,False)):
            b.counts(cell,3,mask,timely)
        self.assertEqual([cell[k] for k in ('n','right','single','timely','excluded',
                                          'covered_ambiguous','available','overlap')],
                         [5,2,3,1,2,1,3,1])
        self.assertIsNone(b.quantify(cell,Counter())['minimum_outside'])
        with self.assertRaises(ValueError):
            b.counts(cell,1,0,False)

    def test_accounting(self):
        audit = b.read('boundary145')
        self.assertEqual(b.digest(b.HERE/'times144.json'),audit['source'])
        self.assertEqual(audit['positions'],dict(tie=105,first=90,later=1570,routine=4319,
                                                separate=4,coincident_routine=33))
        baseline = b.read('scored144')
        self.assertEqual(len(audit['cases']),96)
        for key,row in audit['cases'].items():
            mode,test,phase = key.split('/')
            parts = row['parts']
            self.assertEqual(set(parts),set(b.PARTS))
            for k,v in row['total'].items():
                self.assertEqual(v,sum(c[k] for c in parts.values()))
            for cell in parts.values():
                self.assertEqual(cell['n'],cell['single']+cell['ambiguous'])
                self.assertEqual(cell['n'],cell['right']+cell['excluded']+cell['covered_ambiguous'])
            if test in ('local1','local256'):
                base = baseline['groups'][test[5:]+'/'+mode+'/checked/'+phase]
                for k in ('n','right','available','timely','excluded','ambiguous'):
                    self.assertEqual(row['total'][k],base[k])
            if test in ('local1','archive_room'):
                self.assertLess(row['total']['available'],row['limits']['none']['required'])
                self.assertIsNone(row['limits']['ties']['minimum_outside'])
            if test=='local256':
                self.assertEqual(row,audit['cases'][mode+'/logical/'+phase])

    def test_best_case_counts(self):
        cases = b.read('boundary145')['cases']
        expected = dict(clean=(13,0,0),single=(120,85,85),bursts=(91,54,50),empty=(1102,1011,948))
        for mode,extra in expected.items():
            cells = [cases[f'{mode}/logical/q{q}'] for q in range(6)]
            for j,key in enumerate(('none','ties','ties_first')):
                self.assertEqual(sum(r['limits'][key]['minimum_outside'] for r in cells),extra[j])
            self.assertEqual(sum(r['total']['n'] for r in cells),6088)
            self.assertFalse(cells[5]['limits']['ties']['widen_only'])
            self.assertEqual(cells[3]['parts']['first']['right'],22)
            self.assertEqual(cells[5]['parts']['first']['right'],0)
        clean = [cases[f'clean/logical/q{q}'] for q in range(6)]
        self.assertEqual([r['limits']['none']['minimum_outside'] for r in clean],[0,0,5,3,2,3])
        self.assertEqual([r['limits']['ties']['widen_only'] for r in clean],[True]*5+[False])


if __name__=='__main__':
    unittest.main()
