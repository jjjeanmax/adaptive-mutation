"""Limits, pairing and numerical audit of existing records. No timing run."""
import json
import unittest

import timing262d as t


def sample(a,b,issue=4,apply=5,mask=1):
    return [dict(begin=0,start=1,end=a+1),
            dict(begin=0,start=10,issued=issue+10,applied=apply+10,end=apply+11,mask=mask),
            dict(begin=0,start=1,end=b+1)]


class Comparator(unittest.TestCase):
    def test_strict_on_both(self):
        for a,b in ((5,8),(8,5)):
            vals = t.compare(sample(a,b))
            self.assertEqual(vals['read_issued_both'],1)
            self.assertEqual(vals['read_applied_both'],0)
            self.assertEqual(vals['before_own_end'],1)
            self.assertEqual(vals['read_applied_before'],int(a>5))
            self.assertEqual(vals['read_applied_after'],int(b>5))

    def test_different_origins(self):
        vals = t.compare(sample(6,7))
        self.assertEqual(vals['correct_read_applied_both'],1)
        self.assertEqual(vals['correct_task_applied_both'],0)

    def test_limit(self):
        row = sample(t.LIMIT+1,t.LIMIT+1,t.LIMIT-1,t.LIMIT)
        vals = t.compare(row)
        self.assertEqual(vals['read_issued_both'],1)
        self.assertEqual(vals['read_applied_both'],0)

    def test_ambiguity(self):
        for mask in range(2,64):
            vals = t.compare(sample(6,7,mask=mask))
            self.assertEqual(vals['correct_read_applied_both'],0)
            self.assertEqual(vals['read_applied_both'],1)
            self.assertEqual(vals['ambiguous_kept'],int(mask&1))
            self.assertEqual(vals['excluded'],int(not mask&1))

    def test_zero_control(self):
        val = t.costs([[0,15,0]])
        self.assertIsNone(val['factor'])
        self.assertEqual(val['zero'],[1,0,1])

    def test_ratio_of_totals(self):
        val = t.costs([[1,10,3],[7,20,1]])
        self.assertEqual(val['factor'],5)
        self.assertEqual(val['median_added'],12)


class Records(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(t.DEST.read_bytes())
        self.first = self.data['runs'][0]

    def test_all(self):
        report = t.verify(self.data)
        self.assertEqual(report['groups']['all']['n'],150)
        for w in range(5):
            self.assertEqual(report['groups'][str(w)]['n'],30)

    def test_swapped(self):
        self.first.reverse()
        with self.assertRaises(ValueError):
            t.validate(self.data)

    def test_forged_control(self):
        self.first[2]['mask'] = 1
        with self.assertRaises(ValueError):
            t.validate(self.data)

    def test_overlapping(self):
        self.first[2]['begin'] = self.first[1]['finished']-1
        with self.assertRaises(ValueError):
            t.validate(self.data)

    def test_control_tie_only(self):
        trial = next(row for row in self.data['runs'] if len(row[0]['opening'])>1)
        opening = trial[0]['opening']
        opening[1][0] = opening[0][1]
        t.validate(self.data)
        opening = trial[1]['opening']
        opening[1][0] = opening[0][1]
        with self.assertRaises(ValueError):
            t.validate(self.data)

    def test_control_travel_back_in_time(self):
        trial = next(row for row in self.data['runs'] if len(row[2]['opening'])>1)
        opening = trial[2]['opening']
        opening[1][0] = opening[0][1]-1
        with self.assertRaises(ValueError):
            t.validate(self.data)

    def test_order(self):
        self.first[1]['issued'] = self.first[1]['applied']+1
        with self.assertRaises(ValueError):
            t.validate(self.data)

    def test_preceding_status(self):
        self.first[1]['opening'][0][2] = 409
        with self.assertRaises(ValueError):
            t.validate(self.data)

    def test_wrong_sum(self):
        self.first[2]['row'][-1] += 1
        with self.assertRaises(ValueError):
            t.validate(self.data)

    def test_wrong_counter(self):
        self.data['counts'][0] += 1
        with self.assertRaises(ValueError):
            t.validate(self.data)

    def test_wrong_mask(self):
        self.first[1]['mask'] = 1+self.first[1]['mask']%63
        with self.assertRaises(ValueError):
            t.validate(self.data)

    def test_incomplete(self):
        self.first.pop()
        with self.assertRaises(ValueError):
            t.validate(self.data)


if __name__=='__main__':
    unittest.main()
