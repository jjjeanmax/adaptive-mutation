from unittest import TestCase

from recheck37 import SOURCES, query
from verify37 import groups, read, verify


class Check(TestCase):
    def setUp(self):
        self.meta, self.rows = read()

    def test_counts(self):
        stats = verify(self.meta,self.rows)
        self.assertEqual((stats['raw'],stats['events'],stats['other_format']),(1487,1324,163))
        self.assertEqual((stats['first_gap_s'],stats['credit_gap_s'],stats['pair_gap_s']),
                         (122,11526,10))
        self.assertEqual(stats['declared_source_and_amount'],
                         dict(groups=1244,ambiguous_groups=20,ambiguous_events=70,minimum_mismatch=46))
        self.assertEqual(stats['plus_contract'],
                         dict(groups=1251,ambiguous_groups=18,ambiguous_events=61,minimum_mismatch=39))

    def test_missing_receipt_projection(self):
        self.rows.remove(self.meta['cases'][3]['record'])
        with self.assertRaisesRegex(ValueError,'window pair'):
            verify(self.meta,self.rows)

    def test_double_counting(self):
        with self.assertRaisesRegex(ValueError,'identity'):
            verify(self.meta,self.rows+[self.rows[-1]])

    def test_wrong_recipient(self):
        self.meta['cases'][3]['record'][6] += 1
        with self.assertRaisesRegex(ValueError,'recipient link'):
            verify(self.meta,self.rows)

    def test_disagreeing_issuer(self):
        self.meta['official'] = self.meta['cases'][4]['record'][5]
        with self.assertRaisesRegex(ValueError,'recipient link'):
            verify(self.meta,self.rows)

    def test_only_declared_sender(self):
        self.meta['cases'][4]['sender'] = self.meta['cases'][4]['record'][3]
        with self.assertRaisesRegex(ValueError,'sender'):
            verify(self.meta,self.rows)

    def test_unrelated_shape(self):
        counts = groups([[1,0,1,1,2,3,4], [2,0,1,1,2,3,5], [2,1,2,1,2,3,5]],True)
        self.assertEqual(counts,dict(groups=1,ambiguous_groups=1,ambiguous_events=3,minimum_mismatch=1))

    def test_premature_event(self):
        self.meta['blocks'][-1][2] -= 2
        with self.assertRaisesRegex(ValueError,'clock'):
            verify(self.meta,self.rows)

    def test_read_only(self):
        for endpoint,method in [('', 'eth_getLogs'), (SOURCES[0], 'other')]:
            with self.assertRaisesRegex(ValueError,'read-only scope'):
                query(endpoint, method)
