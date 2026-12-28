"""Only check the stored 262B measurements. Never start a new timed run."""
import json
import unittest

import timing262b as t


class Deadlines(unittest.TestCase):
    def test_strict_cut(self):
        for end in (9,t.LIMIT-1,t.LIMIT,t.LIMIT+1):
            bound = min(end,t.LIMIT)
            self.assertTrue(t.in_time(bound-1,0,end))
            self.assertFalse(t.in_time(bound,0,end))
            self.assertFalse(t.in_time(-1,0,end))

    def test_received_is_not_applied(self):
        row = dict(mask=1,opening=[[0]],start=10,observed=12,issued=13,received=14,
                   valid=15,applied=16,end=16)
        counts = t.classify(row)
        self.assertEqual(counts['correct_received'],1)
        self.assertEqual(counts['correct_valid'],1)
        self.assertEqual(counts['correct_applied'],0)
        self.assertEqual(counts['correct'],1)

    def test_task_budget(self):
        row = dict(mask=1,opening=[[0]],start=t.LIMIT,observed=t.LIMIT+1,issued=t.LIMIT+2,
                   received=t.LIMIT+3,valid=t.LIMIT+4,applied=t.LIMIT+5,end=t.LIMIT+6)
        counts = t.classify(row)
        self.assertEqual(counts['correct_applied'],1)
        self.assertEqual(counts['task_correct_applied'],0)

    def test_larger_or_wrong_mask(self):
        for m in range(2,64):
            row = dict(mask=m,opening=[[0]],start=10,observed=12,issued=13,
                       received=14,valid=15,applied=16,end=17)
            counts = t.classify(row)
            self.assertEqual(counts['applied'],1)
            self.assertEqual(counts['correct_applied'],0)
            self.assertEqual(counts['ambiguous_kept'],m&1)
            self.assertEqual(counts['excluded'],1-(m&1))


class Stored(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(t.DEST.read_bytes())
        self.first = self.data['rows'][0]

    def test_complete_replay(self):
        result = t.verify(self.data)
        self.assertEqual(result['all']['n'],150)
        for group in range(5):
            self.assertEqual(result[str(group)]['n'],30)

    def test_missing(self):
        self.data['rows'].pop()
        with self.assertRaises(ValueError):
            t.verify(self.data)

    def test_wrong_sum(self):
        self.first['row'][-1] += 1
        with self.assertRaises(ValueError):
            t.verify(self.data)

    def test_before_issue(self):
        self.first['received'] = self.first['issued']-1
        with self.assertRaises(ValueError):
            t.verify(self.data)

    def test_wrong_answer(self):
        self.first['mask'] = 1+self.first['mask']%63
        with self.assertRaises(ValueError):
            t.verify(self.data)

    def test_wrong_cause(self):
        self.first['opening'][0][-1] = 401
        with self.assertRaises(ValueError):
            t.verify(self.data)

    def test_foreign(self):
        self.first['order'] += 1
        with self.assertRaises(ValueError):
            t.verify(self.data)

    def test_wrong_tally(self):
        self.data['totals'][0] += 1
        with self.assertRaises(ValueError):
            t.verify(self.data)


if __name__=='__main__':
    unittest.main()
