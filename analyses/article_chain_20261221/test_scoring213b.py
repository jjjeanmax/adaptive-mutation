import unittest

import score213b as s


class SharedAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.control = [1,1,1,1,2,3,4,5,6,7,8,9,0,0]
        self.pipe = [1,2,3,4,2,4,6,8,9,10,11,12,1,1]
        self.shared = [1,2,3,4,2,4,6,8,9,10,11,12,1,1]

    def test_equal_times_do_not_change_primary_outcome(self):
        b = self.shared
        b[9] = b[8]
        self.assertEqual(s.success(b,12,9,16,16),
                         dict(correct=False,strict=False,common=False,ordered=True))
        self.assertFalse(any(s.success(b,12,9,17,16).values()))
        b[13] = 0
        self.assertFalse(any(s.success(b,12,9,16,16).values()))

    def test_invalid_confirmation(self):
        for i,k in ((12,0),(13,0),(1,5),(9,8),(10,9)):
            shared = self.shared.copy()
            shared[i] = k
            with self.assertRaises(ValueError):
                s.parse(self.control+self.pipe+shared,0,0)

    def test_unavailable_stays_unknown(self):
        self.shared[12:] = [0,0]
        b = s.parse(self.control+self.pipe+self.shared,0,0)['shared']
        self.assertFalse(any(s.success(b,12,10,1,1).values()))

    def test_sealed_groups_and_ledgers(self):
        rows = s.p.c.read('live213b')
        self.assertEqual(rows['pins'],s.x.pins())
        self.assertEqual(s.digest(s.HERE/'live213b.json'),s.PIN)
        total = 0
        for j in range(24):
            key = f'r08b/{s.v.MODES[j%2]}/{j//2}/pair'
            sample = rows['records'].pop(key)
            self.assertEqual(sample['emitted']['pipe'],sample['emitted']['shared'])
            for arm,buckets in sample['ledger'].items():
                n = sum(row[0] for row in buckets.values())
                masks = s.metrics.old.unpack({'masks':sample['applied'][arm]},n)
                self.assertEqual(buckets,s.metrics.ledger(masks,s.SIZE))
            for g,row in enumerate(s.t.unpack(sample['trace'])):
                s.parse(row,j,g)
                total += 1
        self.assertEqual(total,10240)
        self.assertFalse(rows['records'])
