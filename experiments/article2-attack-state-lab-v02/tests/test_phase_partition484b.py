from itertools import product
import unittest

from phase_partition484b import RULES, classes, classify, estimate


def grid(fn, n=4):
    return tuple(tuple(int(fn(i,j)) for j in range(n)) for i in range(n))


EQ = grid(lambda r,x: r==x)
SHIFT = grid(lambda r,x: x==(r+1)%4)
FIXED = grid(lambda r,x: x==0)
ROTATE = grid(lambda r,x: x+r)


class ConsumerTests(unittest.TestCase):
    def test_numeric_codes_do_not_matter(self):
        self.assertEqual(classes((21,-1,-1,100)),(0,1,1,2))
        for n in (3,4,9):
            table = grid(lambda r,x: r*73-41*(r==x),n)
            for i in range(n):
                self.assertEqual(estimate('all',None,table,i),(True,8))

    def test_injective_changes(self):
        self.assertTrue(classify('raw',ROTATE,1))
        self.assertFalse(classify('moving',ROTATE,1))
        self.assertFalse(classify('all',ROTATE,1))

    def test_single_row_and_moving_aliases(self):
        self.assertTrue(classify('one',FIXED,0))
        self.assertFalse(classify('all',FIXED,0))
        self.assertTrue(classify('moving',SHIFT,1))
        self.assertFalse(classify('all',SHIFT,1))

    def test_changed_program(self):
        self.assertEqual(estimate('first',EQ,FIXED,0),(True,8))
        self.assertEqual(estimate('all',EQ,FIXED,0),(False,1))
        self.assertEqual(estimate('all',FIXED,EQ,0),(True,8))
        self.assertEqual(estimate('all',EQ,None,0),(None,63))

    def test_missing_and_binary(self):
        for rule in RULES:
            self.assertEqual(estimate(rule,None,None,0),(None,63))
            self.assertIsNone(classify(rule,grid(lambda r,x: r==x,2),1))

    def test_one_missing_exception(self):
        tampered = EQ[:-1]+((6,7,6,9),)
        self.assertFalse(classify('all',tampered,1))
        flat = grid(lambda r,x: 10)
        self.assertFalse(classify('all',flat,0))

    def test_direct_on_complete_ternary_alphabet(self):
        for cells in product((0,1,2), repeat=9):
            a = tuple(cells[k:k+3] for k in range(0,9,3))
            self.assertEqual(classify('all',a,1),classify('direct',a,1))

    def test_invalid_inputs(self):
        for data in ((),[],((1,),),((),(),()),((1,True),(1,3)),EQ[:-1]):
            with self.assertRaises(ValueError):
                classify('all',data,0)
        for k in (-1,4,2.0,True):
            with self.assertRaises(ValueError):
                classify('all',EQ,k)
        with self.assertRaises(ValueError):
            classify('x',None,2)


if __name__=='__main__':
    unittest.main()
