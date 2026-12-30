import unittest

from phase_request_exclusions import Prefix, Calibration, Stream
from test_phase_request_channel import build


class ExclusionsTest(unittest.TestCase):
    def test_start_is_not_gap_or_missing_code(self):
        p = Prefix()
        start = p.observe(0,'GET','C',1)
        p.returned(0,'GET','C',1,None)
        current = p.observe(1,'GET','C',1)
        after_gap = p.observe(2,'GET','C',1)
        self.assertEqual(len({x.short() for x in (start, current, after_gap)}),3)
        p.returned(2,'GET','C',1,200)
        self.assertEqual(p.observe(3,'GET','D',1).earlier, ('gap',))

    def test_two_records_and_no_correct_counterexample(self):
        k = Prefix().observe(0,'GET','C',1)
        c = Calibration()
        for _ in range(2):
            c.add('a',1,k,2)
        self.assertEqual(c.freeze().compare(k),(1,5,1))
        c.add('b',1,k,2)
        t = c.freeze()
        c.add('a',0,k,0)
        self.assertEqual(t.compare(k),(1,5,5))
        self.assertEqual(c.freeze().compare(k),(1,5,1))

    def test_distinct_votes_per_phase(self):
        k = Prefix().observe(0,'GET','G',2)
        c = Calibration()
        for j,q in enumerate([1,0,0,4]):
            c.add('a',j,k,q)
        self.assertEqual(c.freeze().compare(k),(2,19,2))
        d = Calibration()
        for j,q in enumerate([0,0,4]):
            d.add('a',j,k,q)
        self.assertEqual(d.freeze().compare(k),(2,19,3))

    def test_original_mask_survives(self):
        c = Calibration()
        p = Prefix()
        first = p.observe(0,'GET','C',1)
        p.returned(0,'GET','C',1,200)
        nxt = p.observe(1,'GET','D',34)
        for i in range(2):
            c.add('a',i,first,1)
            c.add('a',i,nxt,3)
        s = Stream(build(),c.freeze())
        self.assertEqual(s.issue(0,'GET','C'),3)
        with self.assertRaises(ValueError):
            s.issue(1,'GET','D')
        with self.assertRaises(ValueError):
            s.finish(800)
        s.finish(200)
        self.assertEqual(s.issue(1,'GET','D'),42)

    def test_invalid_or_duplicate(self):
        p = Prefix()
        p.returned(0,'GET','C',1,200)
        for args in [(0,'GET','C',1), (1,'GET',None,1), (1,'GET','O',1),
                     (1,'GET','G',0), (1,'GET','D',64)]:
            with self.assertRaises(ValueError):
                p.observe(*args)
