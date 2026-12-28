import unittest

from live264 import LIMIT, LOG, unpack, a, b64encode
from score264 import cell, passing


class TestTiming(unittest.TestCase):
    def setUp(self):
        self.row = (100,110,5,120,20,25,30,40,45,50,60,8,8,8)
        self.old = (100,100,100,100)

    def test_deadlines_per_route(self):
        for i in (0,1,3):
            values = list(self.row)
            values[i] = 50
            hit = cell(values,3,self.old)
            self.assertEqual((hit['written_local'],hit['written_remote']),(1,0))
            values[i] = 30
            self.assertEqual(cell(values,3,self.old)['written_local'],0)

    def test_old_controls_observed_separately(self):
        for i in range(4):
            previous = list(self.old)
            previous[i] = 30
            hit = cell(self.row,3,previous)
            self.assertEqual((hit['written_local'],hit['strict_local']),(1,0))

    def test_unknown_does_not_count_as_correct(self):
        hit = cell((*self.row[:-3],63,63,63),0,self.old)
        self.assertEqual((hit['unknown'],hit['written_local'],hit['excluded']),(1,0,0))
        self.assertEqual(cell(self.row,0,self.old)['excluded'],1)

    def test_no_late_credit_and_no_rewriting(self):
        row = (LIMIT+1,LIMIT+2,1,LIMIT+3,2,3,LIMIT,LIMIT+1,LIMIT+2,
               LIMIT+3,LIMIT+4,8,8,63)
        self.assertEqual(cell(row,3,self.old)['written_local'],0)
        self.assertEqual(cell(row,0,self.old)['excluded'],1)
        self.assertEqual(cell(row,0,self.old)['remote_excluded'],0)
        for mask in (8,63):
            data = LOG.pack(*row[:-1],mask)
            entry = (1,a.pin(data),b64encode(data).decode())
            if mask!=63:
                with self.assertRaises(ValueError):
                    list(unpack(entry))
            else:
                self.assertEqual(list(unpack(entry)),[row])

    def test_thresholds_per_phase_in_each_full_run(self):
        lines = [[[20,1,19,17,16,16,16] for _ in range(6)] for _ in range(4)]
        lines.append([[0]*7 for _ in range(6)])
        self.assertEqual(passing(lines)['strict_remote'],4)
        lines[2][4][-1] = 15
        lines[1][1][1] = 2
        self.assertEqual(passing(lines)['strict_remote'],2)
        self.assertEqual(passing(lines)['strict_local'],3)
