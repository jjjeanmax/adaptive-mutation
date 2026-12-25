"""Audit previously sealed totals without requiring any original log files."""
import itertools
from collections import Counter
import unittest
import limits158 as a
import score158 as first
import score158b as second
from score158 import read, digest, HERE, quality


class Audit158(unittest.TestCase):
    def test_dictionary_dp_against_exhaustive_search(self):
        for cells in ([(10,0),(1,1),(4,2),(0,5),(2,1)], [(1,2)], [], [(3,1),(3,1)]):
            for budget in range(7):
                subsets = itertools.chain.from_iterable(itertools.combinations(cells,k)
                                                        for k in range(len(cells)+1))
                want = max(sum(n for n,m in s) for s in subsets if sum(m for n,m in s)<=budget)
                self.assertEqual(a.max_hits(cells,budget),want)

    def test_minimum_and_maximum_are_inclusive(self):
        rows = {f'q{i}':dict(total=20,right=16,excluded=1) for i in range(6)}
        self.assertEqual(quality(rows),dict(correct=True,error=True))
        rows['q5']['total'] = 19
        self.assertFalse(quality(rows)['error'])
        rows['q5']['total'] = 21
        self.assertFalse(quality(rows)['correct'])

    def test_references_and_scale(self):
        for name,module in [('158',first), ('158b',second)]:
            data = read('sealed'+name)
            self.assertEqual(digest(HERE/f'sealed{name}.json'),module.SEAL)
            self.assertEqual(digest(HERE/f'model{name}.json'),data['model'])
            s = read('score'+name)
            self.assertEqual(s['source'],module.SEAL)
            for i in range(12):
                self.assertEqual(data['entries'][f'scaled/{i}'],data['entries'][f'clean/{i}'])
            for k,rows in s['groups'].items():
                by_phase = sum((Counter(rows[f'q{i}']) for i in range(6)), Counter())
                self.assertEqual(by_phase,Counter(rows['all']))
                self.assertEqual(s['criteria'][k],quality(rows))
                for row in rows.values():
                    self.assertEqual(row['right']+row['unknown']+row['excluded'],row['total'])
                if k in s['pairs']:
                    pairs = s['pairs'][k]
                    self.assertEqual(sum((Counter(v) for n,v in pairs.items()
                                          if n!='all'), Counter()),Counter(pairs['all']))
                    self.assertEqual(pairs['all']['n'],328)
                    self.assertEqual(sum((Counter(x) for x in s['runs'][k].values()), Counter()),
                                     Counter(rows['all']))

    def test_comparison_does_not_claim_gain(self):
        s = read('score158b')
        self.assertEqual(s['comparisons'],second.compare(s['groups'],s['pairs']))
        self.assertFalse(any(c['met'] for c in s['comparisons'].values()))
        for name in ('change','rank'):
            key = f'clean/{name}/chosen'
            self.assertEqual(s['pairs'][key]['all']['right'],269)
            self.assertEqual(s['pairs'][key]['q2']['right'],0)
            self.assertEqual(s['groups']['empty/'+name+'/chosen']['all']['unknown'],6088)
            for part,n in [('test',24669),('r06',170636)]:
                self.assertEqual(s['groups'][f'{part}/{name}/chosen']['all']['total']+
                                 s['unbound'][part],n)

    def test_relabel_only_never_changes_decisions(self):
        data = read('limits158')
        self.assertEqual(data['source'],second.SEAL)
        for k,values in data['scores'].items():
            self.assertEqual(quality(values),data['criteria'][k])
            self.assertEqual(values['all']['total'],6088)
            for phase,limit in data['ceilings'][k].items():
                self.assertEqual(limit['n'],values[phase]['total'])
                self.assertEqual(limit['impossible'],5*limit['upper']<4*limit['n'])
                if quality(values)['error']:
                    self.assertLessEqual(values[phase]['right'],limit['upper'])
        for name in ('change','rank','equal'):
            a0,a1 = (data['scores'][x+'/'+name]['all'] for x in ('stamp','order'))
            self.assertEqual(a0['unknown'],a1['unknown'])
            self.assertLessEqual(abs(a1['right']-a0['right']),data['counts']['before'])
        for q,bound in [('q3',266),('q4',101)]:
            row = data['ceilings']['stamp/rank'][q]
            self.assertTrue(row['impossible'])
            self.assertEqual(row['upper'],bound)

    def test_pilot_counts(self):
        p = read('trial158')
        self.assertEqual(p['packets'],144)
        for name,rows in p['by_role'].items():
            self.assertEqual(rows['n'],sum(p['old'][name].values()))
            self.assertEqual(rows['n'],rows['unsupported_source'])
            self.assertEqual(rows['n'],sum(v for k,v in rows.items() if k.startswith('interval_')))
            self.assertEqual(rows['n'],sum(v for k,v in rows.items() if k.startswith('current_')))
        row = p['by_role']['B_running']
        self.assertEqual(row['immediate']+row['refreshed'],27)
        self.assertEqual(p['old']['B_running'],dict(quiet=27,unknown=45))
