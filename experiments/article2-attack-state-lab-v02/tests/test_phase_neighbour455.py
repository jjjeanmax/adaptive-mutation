from itertools import product
from unittest import TestCase

from phase_neighbour455 import Neighbourhood, ALL, maximum, WIDTH


class Base:
    def issue(self, h, visible, op):
        assert len(h)<=3 and h==visible
        return (16,)*6


class TestNeighbourhood(TestCase):
    def test_exact_and_replacement(self):
        h = (('C',200),)*6
        m = Neighbourhood([(h,'C',3),(h,'C',3),(h,'O',0)], Base())
        self.assertEqual(m.issue(h,'C'),(16,8,8,8,8))
        self.assertEqual(m.issue(h,'O'),(16,1,1,1,1))
        self.assertEqual(m.issue(h,'D'),(16,16,16,8,8))
        for i in range(6):
            changed = h[:i]+(('G',200),)+h[i+1:]
            self.assertEqual(m.issue(changed,'C'),(16,16,8,8,8))

    def test_code_and_length(self):
        h = (('C',200),)*6
        m = Neighbourhood([(h,'C',3)],Base())
        for wrong in [h[:-1],h[:-1]+(('C',401),),h[:-2]+(('G',200),)*2]:
            self.assertEqual(m.issue(wrong,'C'),(16,16,16,16,ALL))
        for bad in (list(h),h+h,((None,200),),(('G',True),),(('D',None),)):
            with self.assertRaises(ValueError):
                m.issue(bad,'C')

    def test_conflict(self):
        a,b = (('G',200),),(('R',200),)
        m = Neighbourhood([(b,'R',5),(b,'R',5),(a,'G',0)],Base())
        self.assertEqual(m.issue(b,'G'),(16,16,1,32,33))
        with self.assertRaises(TypeError):
            m.table[b,'R'] = 1

    def test_explicit_distance(self):
        for size in range(WIDTH+1):
            histories = [tuple((a,200) for a in row)
                         for row in product('GD',repeat=size)]
            train = [(h,op,j%6) for j,(h,op) in enumerate(product(histories,'GD')) if j%3]
            m = Neighbourhood(train,Base())
            for h,op in product(histories,'GDO'):
                buckets = [[0]*6 for _ in range(3)]
                for v,o,q in train:
                    mismatch = sum(a!=b for a,b in zip(h,v))
                    if mismatch+(op!=o)<=1:
                        buckets[2 if op!=o else mismatch][q] += 1
                exact,past,current = map(maximum,buckets)
                both = maximum([a+b for a,b in zip(*buckets[1:])])
                self.assertEqual(m.issue(h,op),(16,exact or 16,exact or past or 16,
                                                exact or both or 16,exact or (past|current) or ALL))
