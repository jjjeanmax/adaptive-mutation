import unittest

import score216b as s


class BoundSeriesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = s.report()

    def test_strict_outcomes(self):
        for name,n in [('short',2),('long',3)]:
            row = self.data['counts'][name+'_once_ok']
            self.assertEqual((row['strict'],row['strict_paired'],row['n']),(32,n,32))
            self.assertEqual(row['only_q0'],0)
        self.assertFalse(self.data['diagnostic_passed'])

    def test_foreign_request_risk(self):
        for series in ('replay_old','replay_bound'):
            for key,stats in self.data[series].items():
                with self.subTest(series=series,field=key):
                    self.assertEqual(stats['n'],768)
                    self.assertEqual(stats['old_kept'],256 if key in
                                     ('request','service','resource') else 0)
                    self.assertEqual((stats['new_kept'],stats['new_unique']),(0,0))
        self.assertEqual(len(self.data['replay_old']),6)
        self.assertFalse(any(self.data['differences'].values()))

    def test_receipt_not_rebound(self):
        record = s.t.unpack(s.p.c.read('live216b')['observed'])[0][1]
        self.assertEqual(s.replay(record)[1],record[10][1])
        bad = list(record)
        bad[7] = bad[6][3]
        self.assertEqual(s.replay(bad)[1],list(s.Outcome()))
        bad = list(record)
        bad[1] = [*bad[1][:-1],1000]
        self.assertEqual(s.replay(bad)[1],list(s.Outcome()))
