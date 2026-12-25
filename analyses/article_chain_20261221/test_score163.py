import unittest

import score163 as s


def event():
    # ordered relative times from an artificial group
    return [30,40,50,53,60,65,68,70,73,79,8,1]


class TestEntryTiming(unittest.TestCase):
    def test_different_controls(self):
        zero,one,row = event(),event(),event()
        zero[7] = 50
        self.assertTrue(s.flags(zero,one,row,3)['strict'])
        self.assertFalse(s.flags(zero,one,row,4)['strict'])
        self.assertFalse(s.flags(zero,one,row,3)['u1'])

    def test_equal_deadlines(self):
        for j in (1,4,7):
            row = event()
            row[j] = row[2]
            self.assertFalse(s.flags(event(),event(),row,3)['strict'])

    def test_return_requires_availability(self):
        row = event()
        row[-2:] = [s.ALL,0]
        self.assertFalse(s.flags(event(),event(),row,3)['live'])
        self.assertEqual(s.count_miss(41,49,row),'issued_after_start')
        self.assertEqual(s.count_miss(33,49,row),'during_publish_window')
        self.assertEqual(s.count_miss(33,39,row),'other_miss')

    def test_expiry(self):
        row = event()
        row[2] = s.LIMIT
        row[4] = row[7] = s.LIMIT+1
        self.assertFalse(s.flags(row,row,row,3)['strict'])
        with self.assertRaises(ValueError):
            s.validate(([15,18,4,20,90,100],[row]),3,[8])

    def test_forged_present_or_missing(self):
        row = event()
        s.validate(([31,49,4,20,90,100],[row]),3,[8])
        for issued,published in ((41,60),(50,40),(3,10)):
            with self.assertRaises(ValueError):
                s.validate(([issued,published,4,20,90,100],[row]),3,[8])
        row[-1] = 0
        with self.assertRaises(ValueError):
            s.validate(([41,60,4,20,90,100],[row]),3,[8])
        row[-2] = s.ALL
        s.validate(([41,60,4,20,90,100],[row]),3,[8])

    def test_no_remote_substitution(self):
        s.validate(([3,None,4,20,90,100],[event()]),2,[8])
        with self.assertRaises(ValueError):
            s.validate(([3,None,4,20,90,100],[event()]),4,[8])
        with self.assertRaises(ValueError):
            s.validate(([3,None,4,4,90,100],[event()]),4,[16])

    def test_complete_record(self):
        rows = list(s.measurements())
        self.assertEqual(len(rows),24)
        for size in (1,256):
            subset = [gs for _,n,gs,_ in rows if n==size]
            self.assertEqual(sum(map(len,subset)),5120)
            for k in range(5):
                self.assertEqual(sum(len(arms[k][1]) for gs in subset for _,arms in gs),6088)
