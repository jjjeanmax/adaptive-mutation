import unittest
from collections import Counter, defaultdict

import score236 as s
from capture236 import notices, visible, codec


class ReviewTests(unittest.TestCase):
    def test_strict_delivery_and_no_future_service_dictionary(self):
        record = 10, 11, 'old', 'new'
        self.assertIsNone(visible(record,{},12))
        self.assertIsNone(visible(record,{'old':2},11))
        now,late,wrong = notices(record,{'old':2},12)
        self.assertEqual(now.service,2)
        self.assertIsNone(late)
        self.assertIsNone(wrong)
        self.assertEqual(visible(record,{'new':3},12,wrong=True).service,3)
        self.assertIsNone(visible(record,{'old':2},11+s.h.GAP,late=True))

    def test_one_way_changes_and_baseline_pin(self):
        arr = codec.encode(bytes([1,3,2,10]))
        self.assertEqual(s.masks(arr,('b','x'),[1,2]),{'b':(1,2),'x':(3,10)})
        with self.assertRaises(ValueError):
            s.masks(arr,('b','x'),[1,1])
        with self.assertRaises(ValueError):
            s.masks(codec.encode(bytes([1,2])),('b','x'),[1])

    def test_missed_receipt_does_not_improve_exclusions(self):
        g = defaultdict(Counter)
        rows = [(0,0,0,1),(0,0,0,0)]
        out = s.compare(g,rows,['before','apart'],set(),{0},[(1,1,0,2)],
                        [1,1],[1,3],[False,True])
        self.assertEqual(out[1]['excluded'],1)
        self.assertEqual(out[0]['correct'],0)
        self.assertEqual(g['all']['lost'],1)
        self.assertEqual(g['first']['n'],1)
        self.assertEqual(g['pair']['correct'],0)

    def test_full_denominator(self):
        rows = [Counter(n=n,correct=c,excluded=e)
                for n,c,e in [(20,16,1),(20,15,0),(19,18,1),(0,0,0)]]
        self.assertEqual(s.gates(rows),[0])

    def test_agree_on_fixed_denominators(self):
        self.assertEqual(s.joint([(0,1),(1,0)],[],[1,1],[3,3],{0})['max_delta_e'],-1)
        # One of the tied tasks has the returning phase, never both.
        b = [((0,1),[(1,0),(0,1)])]
        out = s.joint([],b,[1,1],[3,3],{0,1})
        self.assertEqual((out['min_n'],out['max_n']),(1,1))
        self.assertEqual((out['min_delta_e'],out['max_delta_e']),(-1,-1))


if __name__ == '__main__':
    unittest.main()
