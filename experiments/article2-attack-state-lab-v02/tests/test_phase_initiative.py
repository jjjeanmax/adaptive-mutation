import unittest
from itertools import product

import phase_initiative as m


class TestInitiative(unittest.TestCase):
    def setUp(self):
        self.rows = (m.Exchange(1, 15, 16, 8), m.Exchange(10, 21, 22, 16))

    def test_strict_boundaries(self):
        self.assertEqual(m.interval(self.rows), (8, 11))
        self.assertEqual([m.compare(30, x, self.rows) for x in range(37, 43)],
                         [1, 0, 0, 0, 0, -1])

    def test_exhaustive_offsets(self):
        for a,b,c,d in product(range(4), repeat=4):
            rows = (m.Exchange(20, 25+a, 31, 26+b), m.Exchange(45, 50+c, 54, 49+d))
            possible = [t for t in range(-10, 20)
                        if all(x.sent+t <= x.seen and x.replied <= x.received+t for x in rows)]
            self.assertEqual(m.interval(rows), (min(possible), max(possible)))
            for t in range(-4, 17):
                expected = {-1 if v < t else 1 if v > t else 0 for v in possible}
                self.assertEqual(m.compare(120, 120+t, rows),
                                 next(iter(expected)) if len(expected)==1 else 0)

    def test_unknown(self):
        for rows in ((), self.rows[::-1], self.rows*2, self.rows+(m.Exchange(60,200,201,62),),
                     (m.Exchange(1, 3, 5, 1),), (m.Exchange(True, 4, 4, 3),)):
            self.assertIsNone(m.interval(rows))
            self.assertEqual(m.compare(300, 555, rows), 0)
        for t in (None, True, 0, -1, 2.0, '10', 16):
            self.assertEqual(m.compare(t, 90, self.rows), 0)

    def test_no_role(self):
        for o in (23, 41, 90, None):
            v = m.Request((1,-1),self.rows,30,o)
            r = m.experiments(v, 600)
            self.assertEqual(len(r), len(m.ARMS))
            self.assertEqual(r[-1],m.observe(v))
            self.assertEqual(r[-1].phases, m.CLOSED)
            self.assertEqual(r[-1].direction,r[4].direction)
            self.assertFalse(any(x.automatic_defender_action_authorized for x in r))
            self.assertEqual(r[6].phases, m.CLOSED)
        self.assertEqual(m.observe(None),m.estimate(0))

    def test_negative_clock_offset_and_shift(self):
        rows = (m.Exchange(200, 101, 105, 206),)
        v=m.Request((-1,),rows,400,310)
        r=m.experiments(v,-20)
        self.assertEqual(r[4].direction,-1)
        self.assertEqual(r[7].direction,1)
        self.assertEqual(r[2].direction,1)

    def test_omit_last(self):
        v=m.Request((1,1), self.rows, 30, 42)
        r=m.experiments(v,0)
        self.assertEqual(r[4].direction,-1)
        self.assertEqual(r[5].direction,0)
        with self.assertRaises(ValueError):
            m.experiments(v._replace(history=(True,1)),2)
        with self.assertRaises(ValueError):
            m.estimate(False)
