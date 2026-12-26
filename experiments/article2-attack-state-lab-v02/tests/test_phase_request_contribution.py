from itertools import product
import unittest
from phase_request_contribution import (
    assess, Evidence, Mandate, Finding, encode, decode, Work, Grant, BASE, SCALE, MAX_VALUE)
from phase_request_once import Receipt
from phase_request_history import LIMIT


class Fields(unittest.TestCase):
    def setUp(self):
        self.w = Work('s','t',1,'r',1,5)
        self.g = Grant(self.w,'here',2,True)
        self.r = Receipt(self.w,10,20,16)
        self.v = (4,5,9,8)*4
        self.a = (1,0)*8
        self.b = (0,1)*8
        self.m = Mandate(self.g,1,self.a)
        self.e = Evidence(self.w,'here',24,sum(encode(self.v)[::2]),self.a,True)

    def call(self,**change):
        args = dict(expected=self.w,opened=10,receipt=self.r,mandate=self.m,current=self.g,
                    record=self.e,values=self.v,cut=25,trusted=True)
        args.update(change)
        return assess(**args)

    def test_equal_totals(self):
        self.assertEqual(self.call(),Finding(True,17,1))
        new = self.e._replace(packed=sum(encode(self.v)[1::2]),counts=self.b)
        self.assertEqual(self.e.packed//SCALE,new.packed//SCALE)
        self.assertEqual(self.call(record=new),Finding(False,17,17))
        # A joint substitution that preserves the sum is invisible.
        self.assertEqual(self.call(record=new,mandate=self.m._replace(counts=self.b)),
                         Finding(True,17,1))

    def test_all_selections(self):
        v = (0,MAX_VALUE)*8
        tagged = encode(v)
        for bits in product(range(2),repeat=8):
            total = sum(tagged[2*i+b] for i,b in enumerate(bits))
            self.assertEqual(decode(total),(sum(bits)*MAX_VALUE,tuple(j for b in bits for j in (1-b,b))))

    def test_corruption(self):
        for v in (self.v[:-1],(-1,)*16,(501,)*16,(True,)*16):
            with self.assertRaises(ValueError):
                encode(v)
            self.assertEqual(self.call(values=v),Finding())
        for x in (None,0,False,-1,BASE**17,1<<63):
            self.assertIsNone(decode(x))
        for kw in (dict(counts=self.b),dict(packed=self.e.packed+SCALE),
                   dict(work=self.w._replace(task='u')),dict(observed=20),dict(observed=25),
                   dict(local=False),dict(target='other'),dict(counts=(True,False)*8)):
            self.assertEqual(self.call(record=self.e._replace(**kw)),Finding())

    def test_expiry(self):
        for kw in (dict(trusted=1),dict(record=None),dict(cut=10+LIMIT),
                   dict(current=self.g._replace(generation=3)),
                   dict(mandate=self.m._replace(observed=10)),
                   dict(current=self.g._replace(present=False))):
            self.assertEqual(self.call(**kw),Finding())
