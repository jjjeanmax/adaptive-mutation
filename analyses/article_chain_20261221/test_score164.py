import unittest

import score164 as s


def event():
    return [30,40,50,53,60,65,68,70,73,79,8,1]


class TestNativeTiming(unittest.TestCase):
    def test_equal_or_late_clocks(self):
        for j in (1,4,7):
            row = event()
            row[j] = row[2]
            self.assertFalse(s.flags(event(),event(),row,10,10,None)['strict'])
        raw = event()
        raw[7] = 50
        f = s.flags(raw,event(),event(),10,10,None)
        self.assertTrue(f['observed'])
        self.assertFalse(f['strict'] or f['both'])

    def test_publication_bounds(self):
        row = event()
        s.validate(([28,40,41,4,20,90,100],[row]),3,[8])
        for ready,after in [(41,43),(30,28),(27,40)]:
            with self.assertRaises(ValueError):
                s.validate(([28,ready,after,4,20,90,100],[row]),3,[8])
        f = s.flags(event(),event(),row,10,10,40)
        self.assertTrue(f['strict'])
        self.assertFalse(f['confirmed'])
        self.assertTrue(s.flags(event(),event(),row,10,10,39)['confirmed'])

    def test_one_chance(self):
        row = event()
        row[-2:] = [s.ALL,0]
        self.assertEqual(s.count_miss(41,42,45,row),'issued_after_start')
        self.assertEqual(s.count_miss(34,41,45,row),'staged_after_start')
        self.assertEqual(s.count_miss(34,39,45,row),'publication_interval')
        self.assertFalse(s.flags(event(),event(),row,10,10,45)['strict'])
        with self.assertRaises(ValueError):
            s.validate(([28,33,39,4,20,90,100],[row]),3,[8])

    def test_arrival_reference_does_not_replace_primary(self):
        raw = event()
        f = s.flags(raw,event(),event(),1,26,38)
        self.assertTrue(f['strict'])
        self.assertFalse(f['from_arrival'])

    def test_unavailable_never_wins(self):
        row = event()
        row[-2:] = [s.ALL,0]
        self.assertEqual(s.loss(row,s.ALL,0,event()),'miss')
        self.assertEqual(s.loss(event(),8,0,event()),'wrong_or_uncertain')

    def test_passive_control(self):
        row = event()
        row[-2:] = [0,0]
        s.validate(([None,None,None,4,20,90,100],[row]),1,[8])
        with self.assertRaises(ValueError):
            s.validate(([None,None,None,4,20,90,100],[row]),0,[8])
        row[1:5] = [None]*4
        s.validate(([None,None,None,4,20,90,100],[row]),0,[8])

    def test_seal_and_permutations(self):
        self.assertEqual(sum(len(rows) for _,_,_,rows in s.measurements()),12176)
