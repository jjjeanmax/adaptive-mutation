"""Independent arithmetic and time checks for 199."""
import unittest
from collections import Counter
import score199 as s
import score199c as c


class Checks(unittest.TestCase):
    def test_cannot_rewrite_directional_choices(self):
        for p in ([(16,63)],[(1,1)],[(63,32)]):
            with self.assertRaises((ValueError,AssertionError)):
                s.apply(p,[(0,1,1,1,1,0)],0)
        self.assertEqual(s.apply([(63,63)],[(0,1,1,1,1,0)],2),[(1,1)])

    def test_wide_set_released_on_loss(self):
        for x in range(1,64):
            for y in range(1,64):
                self.assertEqual(c.release((x,y),'missing'),x|y)
                self.assertEqual(c.release((x,y),'inverse'),y)
                self.assertEqual(c.release((x,y),'true'),x)

    def test_strict_deadline_and_checksum(self):
        rows = [(0,1,250000001),(0,1,2),(1,250000000,250000001)]
        cell = Counter()
        out = c.timing(cell,rows,[1,16,63],[(i,((i,None,None),)) for i in range(3)])
        self.assertEqual(out,(67+16)*67+63)
        self.assertEqual(cell['within'],2)
        self.assertEqual(cell['projected'],1)

    def test_pair_needs_both_answers(self):
        masks = [(1,1),(16,63)]
        self.assertEqual(s.both(masks,0,1,4,False),1)
        self.assertEqual(s.both(masks,0,1,4,True),0)
        self.assertEqual(s.both(masks,1,0,4,False),0)
