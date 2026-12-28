"""Audit of strict scheduling, ties and the aggregate-only historical control."""
import json
import unittest

import order268 as o


class Ordering(unittest.TestCase):
    def test_strict_window_excludes_ties(self):
        slots = ([10,20],[12,21])
        self.assertEqual(o.first_slot(slots,9),(10,12))
        self.assertEqual(o.first_slot(slots,10),(20,21))
        self.assertIsNone(o.first_slot(slots,20))
        self.assertEqual(o.timing(10,30,40,None)['missing'],1)

    def test_three_independent_bounds(self):
        self.assertEqual(o.timing(1,10,10,(2,9))['eligible'],1)
        self.assertEqual(o.timing(1,9,10,(2,9))['eligible'],0)
        self.assertEqual(o.timing(1,10,9,(2,9))['eligible'],0)
        late = o.timing(1,o.LIMIT+2,o.LIMIT+2,(2,o.LIMIT+1))
        self.assertEqual((late['before_return'],late['within_250ms'],late['eligible']),(1,0,0))
        with self.assertRaises(ValueError):
            o.timing(2,3,7,(2,3))

    def test_invalid_order(self):
        def row(end,start,finish):
            return dict(end_s=end,evaluation_started_s=start,decision_online_s=finish)
        with self.assertRaises(ValueError):
            o.sequence([row(.1,.2,.3),row(.2,.25,.4)])
        with self.assertRaises(ValueError):
            o.sequence([row(.1,.2,.3),row(.1,.4,.5)])

    def test_sealed_totals(self):
        doc = json.loads(o.DEST.read_bytes())
        self.assertEqual(doc['program'],o.a.c.digest(o.Path(o.__file__)))
        self.assertEqual(doc['forecast'],o.previous.LOCK)
        self.assertEqual(doc['score267b'],o.SCORE)
        self.assertTrue(all(doc[k] is None for k in ('delivery','operation_start',
                             'assignment_delivery','forecast_receipt','corporate')))
        c = doc['counts']
        self.assertEqual((c['total'],c['changed'],c['returned_at_receipt']),(6088,46,44))
        self.assertEqual((c['transition_and_return_at_receipt'],c['window']),(20,2))
        self.assertEqual([doc['primary'][k]['changed'] for k in ('q0','q3','q4')],[11,26,9])
        self.assertEqual(sorted(x['window_ns'] for x in doc['positive_intervals']),
                         [15000000,31000000])
        h = doc['historical']['all']
        self.assertEqual((h['n'],h['after_return'],h['within_250ms'],h['eligible']),
                         (184,184,184,0))
        self.assertEqual(doc['historical']['issue_minus_return_ns'],[16000000,235000000])


if __name__=='__main__':
    unittest.main()
