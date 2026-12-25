from collections import Counter
from fractions import Fraction
from itertools import product
import json
import unittest

from audit133d import threshold
from predict133d import src, causal, METHODS
from score133d import weaker_side, metrics, gate


class ScopeAudit(unittest.TestCase):
    def test_request_only(self):
        requests = [('a',dict(id='obj',to='one')),('a',dict(id='obj',to='two'))]
        obs = list(causal(('a','b'),requests))
        self.assertEqual(obs,list(causal(('c','d'),[
            ('c',dict(to='alias',id='any')),('c',dict(id='any',to='next'))])))
        rest = requests+[('b',dict(to='three'))]
        self.assertEqual(obs,list(causal(('a','b'),rest))[:2])
        self.assertTrue(obs[1].recipient.changed)
        self.assertTrue(obs[1].resource.seen)
        self.assertIsNone(obs[1].recipient.listed)
        self.assertNotIn('alias',repr(obs))

    def test_bounded_ambiguity(self):
        self.assertTrue(gate(Counter(correct=16,wrong=1,uncertain=3))['passed'])
        self.assertFalse(gate(Counter(correct=15,wrong=1,uncertain=4))['passed'])
        self.assertFalse(gate(Counter(correct=18,wrong=2))['passed'])
        self.assertFalse(gate(Counter())['passed'])

    def test_tied_thresholds(self):
        for pairs in [[(3,3)]*20,[(3,2)]*20,[(2,1)]*18+[(1,3),(3,2)],
                      [(3,2)]*14+[(2,1)]*5+[(1,3)]]:
            k = len(pairs)
            upper = threshold(pairs)
            actual = 0
            for low,high in product(range(5),repeat=2):
                if low>=high:
                    continue
                fn = sum(p<=low for p,n in pairs)
                fp = sum(n>=high for p,n in pairs)
                if fn*20<=k and fp*20<=k:
                    actual = max(actual,min(sum(p>=high for p,n in pairs),
                                            sum(n<=low for p,n in pairs)))
            self.assertEqual(upper['max_weaker'],actual)

    def test_ambiguity_optimum_with_ties(self):
        counts = [(7,0),(0,8),(2,2),(11,10)]
        cells = [Counter({True:p,False:n}) for p,n in counts]
        trials = []
        for pattern in product((False,True,None),repeat=4):
            tp,tn,fp,fn = (sum(x[i] for x,a in zip(counts,pattern) if choice is a)
                           for i,choice in ((0,True),(1,False),(1,True),(0,False)))
            if fp<=1 and fn<=1:
                trials.append(min(tp,tn))
        self.assertEqual(weaker_side(cells)['weaker'],max(trials))

    def test_portable(self):
        doc = json.loads((src.HERE/'result133d.json').read_bytes())
        audit = json.loads((src.HERE/'audit133d.json').read_bytes())
        for part,n,k in [('val',9721,118),('test',9796,83)]:
            methods = doc['parts'][part]['methods']
            for name in METHODS:
                row = methods[name]
                ref = audit[part]['methods'][name]
                self.assertEqual(sum(v['n'] for v in row['bins'].values()),n)
                self.assertEqual(sum(row['steps']['forced/all/'+side]['n'] for side
                                     in ('positive','negative')),n)
                self.assertEqual(ref['threshold']['pairs'],k)
                self.assertLessEqual(row['matched']['both']['forced'],ref['threshold']['max_forced_both'])
                self.assertLessEqual(ref['threshold']['max_weaker'],ref['features']['weaker'])
                self.assertLessEqual(row['matched']['both']['selective'],k)
                for table in (row['matched']['steps'],row['steps']):
                    for result in table.values():
                        self.assertEqual(result['n'],sum(result[x] for x in ('wrong','correct','uncertain')))
                b = row['brier']
                exact = Fraction(int(b['numerator_hex'],16),int(b['denominator_hex'],16))
                self.assertLessEqual(abs(exact-Fraction(b['decimal12'])),Fraction(1,2*10**12))

    def test_zero_alarms_not_positive_detection(self):
        data = [(('d','a'),('t',),(((1,2,None),),),('hijacked',)),
                (('d','b'),('t',),(((1,2,None),),),('benign',))]
        m = metrics(data,0)
        self.assertEqual(m['negative_streams']['selective'],0)
        self.assertEqual(m['steps']['selective/all/positive']['uncertain'],1)
        self.assertEqual(m['brier']['decimal12'],'0.250000000000')
