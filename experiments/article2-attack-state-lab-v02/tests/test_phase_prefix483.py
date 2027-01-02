import unittest
from collections import Counter
from itertools import product
from random import Random

from phase_prefix483 import PrefixBit, binary_first, partition


def hits(rows,assignment):
    t = 0
    for bit,op in product((False,True),'CG'):
        score = Counter()
        for k,r in rows.items():
            if assignment[k] == bit:
                score.update({q:n for (o,q),n in r.items() if o == op})
        top = max(score.values(),default=0)
        if list(score.values()).count(top) == 1:
            t += top
    return t


class PrefixTests(unittest.TestCase):
    def setUp(self):
        self.lines = [[(older,200,q),('O',200,q),('C',200,q)]
                      for older,q in [('O',3),('G',0),('G',0)]]
        self.m = PrefixBit(self.lines)

    def test_exhaustive_independent_oracle(self):
        rand = Random(483)
        for size in range(1,8):
            for _ in range(9):
                rows = {k:{col:rand.randrange(1,6) for col in product('CG',(0,1,2))}
                        for k in range(size)}
                bits,value = partition(rows)
                self.assertEqual(value,hits(rows,bits))
                self.assertEqual(value,max(hits(rows,trial)
                                 for trial in product((True,False),repeat=size)))
                self.assertFalse(bits[0])

    def test_permutation(self):
        t = PrefixBit(self.lines[::-1])
        self.assertEqual(t.rows,self.m.rows)
        self.assertEqual(t.phase,self.m.phase)

    def test_same_status_different_context(self):
        a,b = [self.m.send(x,'O',200) for x in 'GO']
        self.assertNotEqual(a,b)
        self.assertEqual(self.m.receive('O','C',a),1)
        self.assertEqual(self.m.receive('O','C',b),8)
        self.assertEqual(self.m.frequencies('O','O',200,'C'),(1,1,8,8))

    def test_no_message(self):
        self.assertIsNone(self.m.send('X','O',200))
        self.assertIsNone(self.m.send('G','O',None))
        self.assertIsNone(self.m.send('G','O',409))
        self.assertEqual(self.m.receive('O','C',None),1)
        self.assertEqual(self.m.transition('O','C',None),1)

    def test_no_training_cell(self):
        self.assertEqual(self.m.receive('O','J',True),63)
        self.assertEqual(self.m.receive('','J',None),63)
        self.assertEqual(self.m.receive('G','O',True),1)

    def test_binary(self):
        self.assertEqual(binary_first({0:3,2:2,3:1}),5)
        self.assertEqual(binary_first({0:3,2:2,3:2}),12)
        self.assertEqual(binary_first({0:1}),1)

    def test_untrusted_fields(self):
        for args in (('q0','O',200),('G','!',200),('G','O',True)):
            with self.assertRaises(ValueError):
                self.m.send(*args)
        for args in (('','C',True),('O','C',1),('O',None,None)):
            with self.assertRaises(ValueError):
                self.m.receive(*args)
        for bad in ({},{1:{}},{1:{('C',0):0}},{i:{} for i in range(19)}):
            with self.assertRaises(ValueError):
                partition(bad)

    def test_future_not_an_input(self):
        bit = self.m.send('G','O',200)
        for op in 'CGO':
            self.m.receive('O',op,bit)
            self.assertEqual(bit,self.m.send('G','O',200))
        self.assertEqual(self.m.rows['O'][1],4)
        with self.assertRaises(TypeError):
            self.m.receive('O','C',False,200)

    def test_ties_and_canonical_value(self):
        rows = {1:{('G',0):5,('G',3):5},2:{('G',0):5,('G',3):5}}
        self.assertEqual(partition(rows),({1:False,2:False},0))
        self.assertEqual(partition({1:{('C',3):2}}),({1:False},2))
