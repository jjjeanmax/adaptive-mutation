"""Paired deadlines and independent clocks at receiver and control."""
from copy import deepcopy
import unittest

import score162 as s


def trial():
    first = [1,2,3,4,5,6,7,8,9,10,11,12,1]
    second = [1,2,13,14,15,16,17,18,19,20,21,22,1]
    return (0,[first,second],23,24)


class TestMeasurement(unittest.TestCase):
    def test_published_transport_matrix(self):
        self.assertEqual([m for m in range(7) if s.b.grouped(m)],[1,3,5,6])
        for ok, modes in ((False,[1,3,5]),(True,[1,3,5,6])):
            self.assertEqual([m for m in range(7) if s.grouped(m,ok)],modes)

    def test_serial_and_batch_clocks(self):
        group = trial()
        s.validate(group,6,2,True)
        with self.assertRaises(ValueError):
            s.validate(group,6,2,False)
        series = deepcopy(group)
        series[1][1][:2] = [13,13]
        s.validate(series,6,2,False)
        with self.assertRaises(ValueError):
            s.validate(series,6,2,True)

    def test_group_not_parallel(self):
        group = trial()
        group[1][1][2] = 11
        with self.assertRaises(ValueError):
            s.validate(group,5,2,True)

    def test_common_cutoff_and_alternate_transport(self):
        row = trial()[1][0]
        short = list(row)
        short[9] = row[4]
        self.assertFalse(s.flags(short,row,row,True)['strict'])
        self.assertFalse(s.flags(short,row,row,False)['strict'])
        self.assertTrue(s.flags(short,row,row,False)['matched'])
        self.assertFalse(s.flags(short,row,row,True)['matched'])
        self.assertTrue(s.flags(row,row,row,True)['strict'])

    def test_clock_loss(self):
        row = trial()[1][0]
        for j in (3,6,9):
            broken = list(row)
            broken[j] = row[4]
            self.assertFalse(s.flags(row,row,broken,False)['strict'])
        self.assertFalse(s.flags(row,row,row,False)['u1'])
        self.assertFalse(s.flags(row,row,row,False,s.LIMIT-row[4],s.LIMIT)['local'])

    def test_carry_both_arms(self):
        row = trial()[1][0]
        self.assertEqual(s.carry(5,80,85),0)
        self.assertEqual(s.carry(5,80,79),6)
        self.assertFalse(s.flags(row,row,row,True,6,1)['strict'])
        self.assertTrue(s.flags(row,row,row,True,6,2)['strict'])
        with self.assertRaises(ValueError):
            s.carry(1,1,-1)

    def test_timing_seals_and_controls(self):
        for ok in (False,True):
            rows = list(s.measurements(ok))
            self.assertEqual(len(rows),24)
            for n in (256,1):
                times = [a for _,size,gs,_ in rows if size==n for _,a in gs]
                self.assertEqual(len(times),5120)
                self.assertEqual(sum(len(a[0][1]) for a in times),6088)
                self.assertEqual(sum(len(a[0][1])>1 for a in times),917)
