"""Independent finite checks for the passive r08b identifiability audit."""
from collections import Counter
from itertools import combinations_with_replacement, permutations, product
from pathlib import Path
import unittest

import ident171 as x
from phase_request_series import Intake, Query, Link


def call(i, method='GET', service=1, key='a', after='a', obj=8):
    return i, Intake(Query(str(i), key, obj, method), service), Link(str(i), after)


class Identifiability(unittest.TestCase):
    def test_before_release(self):
        def see(rows):
            return x.features([(1, rows), (2, [call(2)])], set())
        a, b = call(0), call(1, 'POST', 4)
        actual = see([a, b])
        self.assertEqual(actual, see([b, a]))
        self.assertEqual(actual, see([call(0, obj=555), call(1, 'POST', 999, obj=33)]))
        self.assertEqual(actual[1]['m3'], {('POST',)})
        self.assertEqual(actual[2]['m3'], {('POST', 'GET', 'GET'), ('GET', 'POST', 'GET')})
        # The link revealed at closing may affect only a later decision.
        changed = x.features([(1, [call(0, after='z')])], set())
        self.assertEqual(changed[0], actual[0])

    def test_binding_and_loss(self):
        groups = [(1, [call(0, after='z')]), (2, [call(1, 'POST', 7, 'z', 'z')]),
                  (3, [call(2, key='z', after='z'), call(3, key='x', after='x')])]
        data = x.features(groups, {1})
        self.assertEqual(data[2]['s3'], {(('GET',0),(None,None),('GET',0))})
        self.assertEqual(data[2]['m1'], {(None, 'GET')})
        self.assertEqual(data[1]['m0'], {(None,)})
        self.assertEqual(data[3]['m3'], {('GET',)})
        with self.assertRaises(ValueError):
            x.features(groups+[(4,[call(4)])], set())

    def test_binary_and_limited_oracles(self):
        for sizes in [[(3,0),(2,2),(0,3)], [(21,1),(3,3),(1,20),(1,4)],
                      [(20,6),(22,6),(21,6),(21,6),(268,53)]]:
            rows = {k:Counter({3:i,5:j}) for k,(i,j) in enumerate(sizes)}
            expected = sum(min(a,b) for a,b in sizes)
            self.assertEqual(x.bound(rows,(3,5))['min_errors'], expected)
            n,m = map(sum,zip(*sizes))
            def count(decisions, q, field):
                return sum(pair[field] for k,pair in enumerate(sizes) if decisions[k]==q)
            for mode,options in [('binary',(3,5)),('limited',(3,5,None))]:
                outcomes = []
                for assignments in product(options,repeat=len(sizes)):
                    if mode=='limited' and (20*count(assignments,5,0)>n or
                                            20*count(assignments,3,1)>m):
                        continue
                    a,b = count(assignments,3,0), count(assignments,5,1)
                    outcomes.append((min(a*m,b*n),a*m+b*n,a,b))
                best = x.balanced(rows)[mode]
                self.assertEqual(max(outcomes)[2:],(best['q3_right'],best['q5_right']))

    def test_maximum_matching(self):
        # Exhaust all pairings including every allowed subset of the larger side.
        for n in range(1,5):
            for m in range(n,5):
                for left in combinations_with_replacement(range(3), n):
                    for right in combinations_with_replacement(range(3), m):
                        def bins(side):
                            return [side.count(i) for i in range(3)]
                        gains = set()
                        for perm in set(permutations(right, n)):
                            gains.add(sum(int(a>0 and b>0)-int(a==2 and b==2)
                                          for a,b in zip(left,perm,strict=True)))
                        for a,b in [(left,right),(right,left)]:
                            self.assertEqual(x.delta_range(bins(a),bins(b)),(min(gains),max(gains)))

    def test_report(self):
        report = x.s.read('ident171')
        self.assertEqual(report['pins']['script'],x.digest(Path(x.__file__)))
        self.assertEqual(report['pins']['comparison'],x.digest(x.HERE/'score170.json'))
        self.assertEqual(report['pins']['current'],x.s.PIN)
        self.assertEqual(report['pins']['old'],x.s.driver.PIN)
        for mode,hard,limits in [('clean',77,(0,0,0)),('single',76,(2,17,21)),
                                 ('bursts',77,(0,7,10))]:
            r = report['cells'][mode+'/s3/full']['q3q5']
            self.assertEqual(r['min_errors'],hard)
            self.assertFalse(r['fair']['binary']['passes_80'])
            bounds = report['pairs'][mode+'/170']['gain/eligible/all']
            self.assertEqual(tuple(bounds[k] for k in ('lo','actual','hi')),limits)
            for who in ('168','170'):
                a = report['answers']
                for field in ('n','right','excluded','unknown'):
                    def result(view):
                        return a[f'{mode}/{who}/{view}/all'][field]
                    self.assertEqual(result('selected')+result('other'),result('full'))
        self.assertEqual(report['equal']['clean/s3/all']['same'],0)
        self.assertEqual(report['distribution']['q4']['selected'],0)


if __name__=='__main__':
    unittest.main()
