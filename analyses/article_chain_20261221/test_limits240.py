import json
import unittest

from limits240 import counts, audit, HERE


class LimitsTests(unittest.TestCase):
    def test_exact_fifths_and_twentieths(self):
        for n in range(1,151):
            t = counts(dict(n=n,assigned=n,linked=0))['required']
            self.assertTrue(5*(t-1)<4*n<=5*t)
            for x in (n//20,n//20+1):
                self.assertEqual(counts(dict(n=n,excluded=x))['exclusions_over_limit'],
                                 int(20*x>n))

    def test_missing_and_inconsistent(self):
        self.assertIsNone(counts({}))
        with self.assertRaises(ValueError):
            counts(dict(n=1,linked=1,assigned=0))
        with self.assertRaises(ValueError):
            audit(b'{}')

    def test_time_is_an_additional_constraint(self):
        row = dict(n=20,assigned=18)
        for k,room in [(15,None),(16,0),(17,1)]:
            p = counts(dict(row,linked=k))
            self.assertEqual(p['maximum_late_if_no_other_loss'],room)
            self.assertEqual(p['more_claims_required'],0)

    def test_recorded_ceilings(self):
        result = audit((HERE/'compare240c.json').read_bytes())
        self.assertEqual(result,json.loads((HERE/'limits240.json').read_bytes()))
        for mode in ('clean','both_bursts'):
            v = result['arms'][mode+'/loss']
            self.assertEqual([x['more_claims_required'] for x in v['pooled']],[2,0,10,0,0,1])
            self.assertEqual(v['enough_claims_by_phase'],[])
            self.assertTrue(all(x['more_linked_required'] for x in v['pooled']))
