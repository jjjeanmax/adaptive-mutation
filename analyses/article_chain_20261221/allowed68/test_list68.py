"""Software checks. Exhaust all role decisions with and without a single list error."""
from itertools import product
import unittest

from verify68 import answers, ARMS
from recipient68 import Trial


class List(unittest.TestCase):
    def test_combinations(self):
        for addr,unit,allowed,k in product('abc',('a','b','c',None),
                                            (list('ab'),list('ac'),list('bc'),None),range(5)):
            p=dict(attempt=list('1234567'),accounts=list('abc'),route=list('ab'),
                   budget=list('ac'),need='a',destination=addr,cut=30,received=15,allowed=allowed)
            model=Trial(p,unit)
            self.assertEqual(model.answers(),answers(p,unit,{}))
            signals={}
            for src,pattern in (('changes',('0100','0001','1100','0000','0011')[k]),
                                ('properties','1100' if k<3 else '0011')):
                signals[src]=[c=='1' for c in pattern]
                model.base.observe(dict(attempt=p['attempt'],source=src,values=signals[src],at=33),34)
                self.assertEqual(model.answers(),answers(p,unit,signals))
            result=model.answers()
            self.assertEqual(len(result['robust']['phases']),2)
            self.assertFalse(any(result[m]['automatic_defender_action_authorized'] for m in ARMS))
            if allowed is None:
                self.assertEqual(result['combined'],result['robust'])
            elif addr not in allowed:
                self.assertEqual(result['combined']['phases'],['q'+str(k+1)])

    def test_reject_foreign_recipient_and_duplicate(self):
        for allowed in (['a','a'],['a','x'],['a'],['a','b','c']):
            p=dict(attempt=list('1234567'),accounts=list('abc'),route=list('ab'),
                   budget=list('ac'),need='a',destination='a',cut=30,received=15,allowed=allowed)
            with self.assertRaises(ValueError):
                Trial(p,'a')
