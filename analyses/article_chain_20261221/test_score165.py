import unittest

import score165 as s
from test_score164 import event


class TestTwoControls(unittest.TestCase):
    def test_strict_boundaries(self):
        row, first, second = event(), event(), event()
        self.assertEqual(s.classify(row,3,first,second),(True,True,True))
        first[7] = row[2]
        self.assertEqual(s.classify(row,3,first,second),(False,True,False))
        self.assertEqual(s.classify(row,3,second,first),(True,False,False))
        self.assertFalse(any(s.classify(row,2,first,second)))
        for pos in (1,4,7):
            row = event()
            row[pos] = row[2]
            self.assertFalse(any(s.classify(row,3,second,second)))

    def test_joined_issue_is_part_of_decode(self):
        for mode in (3,4):
            s.validate(([23,23,None,4,20,90,100],[event()]),mode,[8])
        s.validate(([25,23,None,4,20,90,100],[event()]),4,[8])
        for mode in (3,5,-1,6):
            with self.assertRaises(ValueError):
                s.validate(([25,23,None,4,20,90,100],[event()]),mode,[8])

    def test_repeat_control_has_no_answers(self):
        row = event()
        row[1:5] = [None]*4
        row[10:] = [0,0]
        arm = [None,23,None,4,20,90,100],[row]
        s.validate(arm,5,[8])
        row[10:] = [8,1]
        with self.assertRaises(ValueError):
            s.validate(arm,5,[8])

    def test_seal_and_counts(self):
        groups = list(s.measurements())
        self.assertEqual(len(groups),24)
        self.assertEqual(sum(len(rows) for _,_,rows,_ in groups),10240)
        self.assertEqual(sum(len(mask) for _,_,_,mask in groups),12176)
