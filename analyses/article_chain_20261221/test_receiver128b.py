"""Offline checks for attribution, observability and resilience in the second trial."""
from collections import Counter
import json
from pathlib import Path
import unittest

import score128b as s


class FrozenReservation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((Path(__file__).parent/'receiver128b_result.json').read_bytes())

    def test_exact_reproduction(self):
        self.assertEqual(self.doc,s.calculate())

    def test_assignment_collisions(self):
        import ambiguity128
        meta,rows = s.load()
        doc = json.loads((Path(__file__).parent/'ambiguity128_result.json').read_bytes())
        self.assertEqual(doc,dict(ambiguity128.analyze(rows),input=meta['sha256_lf']))
        limit = dict(self.doc['limit'],total=12800,cross=0)
        limit['mixed'] = limit.pop('ambiguous')
        self.assertEqual(doc['honest'],limit)
        self.assertEqual(doc['both_worlds_without_ids']['maximum'],12800)
        self.assertEqual(doc['both_worlds_without_ids']['cross'],25600)
        self.assertEqual(doc['no_owner']['cross'],12800)
        self.assertEqual(doc['pairs']['all'],sum(
            (Counter(doc['pairs'][f'q{q}']) for q in range(1,6)),Counter()))

    def test_clock_and_controls(self):
        for label in ('actual','delay5'):
            case = self.doc[label]
            for k,items in case['cells'].items():
                totals = sum(map(Counter,items.values()),Counter())
                self.assertEqual(len(items),24)
                self.assertEqual(totals,case['totals'][k])
                self.assertEqual(totals.total(),12800)
                self.assertEqual(case['methods'][k]['passed'],sum(
                    100*x.get('timely',0)>=80*sum(x.values()) and
                    100*x.get('excluded',0)<=5*sum(x.values()) for x in items.values()))
                events = sum(map(Counter,case['transitions'][k].values()),Counter())
                self.assertEqual(events.total(),4480)
                self.assertEqual(events['timely'],case['methods'][k]['timely_after_change'])
            for k in ('no_book','bad_list','bad_book'):
                self.assertEqual(case['totals'][k],{'uncertain':12800})
            for k in ('both_bad','change_both_bad','bad_base'):
                self.assertEqual(case['totals'][k],{'excluded':12800})
            self.assertEqual(case['cells']['book'],case['cells']['base'])
            table = Counter(case['change_vs_base'])
            self.assertEqual(table.total(),12800)
            self.assertEqual(table['both']+table['loss'],case['totals']['base'].get('timely',0))
            self.assertEqual(table['both']+table['gain'],case['totals']['change'].get('timely',0))
        self.assertEqual(self.doc['source']['before_end'],self.doc['before_end']['all']['delivered'])

    def test_changed_does_not_prove_intent(self):
        a,b = self.doc['sensitivity']
        self.assertEqual(a['values'],[1,0])
        self.assertNotIn(a['truth'],a['assumed'])
        self.assertIn(a['truth'],a['checked'])
        self.assertEqual(b['values'],[1,1])
        self.assertEqual(b['checked'],[2,3])
        self.assertEqual(b['assumed'],b['checked'])
