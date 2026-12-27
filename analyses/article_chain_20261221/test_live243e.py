import json
import unittest

import score243e as s


class PairedDemand(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = s.score(s.load())
        cls.c = cls.result['counts']

    def test_digest(self):
        saved = json.loads(s.OUT.read_bytes())
        self.assertEqual(saved.pop('archive'),s.digest(s.DEST))
        self.assertEqual(saved.pop('program'),s.digest(s.Path(s.__file__)))
        self.assertEqual(saved,self.result)

    def test_timing_and_counterfactual(self):
        a,b = (self.c['intact_single_256'][k] for k in ('remote','local'))
        self.assertEqual((a['valid'],b['valid']),(2,24))
        self.assertEqual((a['fits_if_valid'],b['fits_if_valid']),(0,0))
        for mode in ('remote','local'):
            self.assertEqual(self.c['intact_single_8192'][mode]['valid'],24)
            self.assertEqual(self.c['all'][mode]['late_use'],0)

    def test_withdrawal(self):
        for cond,pair in [('silent',(26,0)),('cancel',(0,0)),('both_lost',(26,48)),
                          ('one_swap',(0,0)),('both_swap',(25,48)),('all',(77,96))]:
            self.assertEqual(tuple(self.c[cond][m]['foreign'] for m in ('remote','local')),pair)
        self.assertEqual(self.result['paired']['all']['valid_gain'],22)
        self.assertEqual(self.result['paired']['all']['valid_loss'],0)

    def test_reject_modified(self):
        for mode in ('local','remote','control'):
            raw = s.load()
            raw['rows'][0]['arms'][mode]['changed'][0][0] += 10
            with self.assertRaises(ValueError):
                s.score(raw)
        for mode in ('local','remote'):
            raw = s.load()
            raw['rows'][0]['arms'][mode]['cell'] += 10
            with self.assertRaises(ValueError):
                s.score(raw)

    def test_conditions(self):
        a = self.c['all']
        for field in ('right','wrong','unknown','dual'):
            self.assertEqual(a['local'][field],a['remote'][field])
        groups = {}
        for r in s.load()['rows']:
            k = r['n'],r['fault'],r['group']
            groups.setdefault(k,[]).append(tuple(r['order']))
        self.assertEqual(len(groups),44)
        for orders in groups.values():
            self.assertEqual({orders.count(p) for p in s.x.ORDERS},{2})
