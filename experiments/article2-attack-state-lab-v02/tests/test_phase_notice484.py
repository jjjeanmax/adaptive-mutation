import unittest
from itertools import product
from random import Random

from phase_notice484 import Lane, shared, suffix_table, phase_table
from phase_recency480c import Memory,advance
from phase_scope467 import ALPHABET, _fit, infer, _grid


class Tiny:
    phase = [{'C':(0,8),'G':(0,2)}]
    direct = [{'C':(0,8),'G':(0,1)}]
    map = {(404,False):1,(409,False):2}


def lines():
    return [[(op,200,q) for op in s] for s,q in
            [('CGGGCCGCGCG',3),('GCGCGCGCGCG',0),('GGGGCCCCC',1)]]


class TestAdvance(unittest.TestCase):
    def test_flip(self):
        for status,expected in [(409,2),(404,1)]:
            s = Lane(Tiny())
            self.assertEqual(s.take('C'),(8,)*5)
            self.assertTrue(s.receive(s.send(status)))
            self.assertEqual(s.take('C')[3:],(expected,expected))
            self.assertEqual(s.take('C'),(8,)*5)

    def test_negative_silent(self):
        s = Lane(Tiny())
        s.take('G')
        for k in (200,401,None):
            self.assertIsNone(s.send(k))
        self.assertTrue(s.receive(s.send(409)))
        self.assertEqual(s.take('C'),(8,8,2,8,8))

    def test_first_and_invalid(self):
        s = Lane(Tiny())
        with self.assertRaises(ValueError):
            s.send(409)
        self.assertFalse(s.receive((s.tag,0,1,False)))
        s.take('C')
        for k in (True,409.0,41):
            with self.assertRaises(ValueError):
                s.send(k)
        for k in (0,True,63,-1):
            with self.assertRaises(ValueError):
                s.receive((s.tag,1,k,False))
        for op in ('','X?',None):
            with self.assertRaises(ValueError):
                s.take(op)

    def test_delayed_and_foreign(self):
        a,b = Lane(Tiny()),Lane(Tiny())
        a.take('C')
        b.take('C')
        packet = a.send(409)
        self.assertFalse(b.receive(packet))
        a.take('C')
        self.assertFalse(a.receive(packet))
        self.assertEqual(a.take('C'),(8,)*5)

    def test_idempotence(self):
        a = Lane(Tiny())
        a.take('C')
        self.assertTrue(a.receive(a.send(409)))
        self.assertTrue(a.receive(a.send(409)))
        with self.assertRaises(ValueError):
            a.receive(a.send(404))
        self.assertEqual(a.take('C')[3],2)

    def test_unanimity(self):
        x = [('G',200,0),('C',404,3),('G',200,0)]
        y = x[:2]+[('C',200,3)]
        self.assertEqual(shared(([x],[y]))[0],{(200,True):8})
        self.assertEqual(shared(([x],[x]))[0],{(200,True):8,(404,False):1})
        with self.assertRaises(ValueError):
            shared(([x],[]))

    def test_suffix(self):
        m = Memory(lines(),distinct=False)
        table = suffix_table(lines())
        samples = list(product('CG',repeat=11))
        rng = Random(484)
        for seq in samples + [rng.choices(sorted(ALPHABET),k=200) for i in range(10)]:
            i,tail = 0,()
            for j,op in enumerate(seq):
                i,mask = table[i][op]
                self.assertEqual(mask,m.find(tail,j,op)[1])
                tail = advance(tail,op,False)

    def test_phase(self):
        _,weights = _fit(lines(),False)
        table = phase_table(lines())
        for seq in product('CGJ',repeat=4):
            i,prior = 0,{None:1.}
            for op in seq:
                prior,(_,_,probs) = infer(weights,prior,op,None)
                i,mask = table[i][op]
                if max(probs)-min(probs)<1e-12:
                    self.assertEqual(mask,63)
                else:
                    self.assertEqual(mask,sum(1<<j for j,v in enumerate(probs)
                                              if max(probs)-v<=1e-12))
                prior = {v:k/64 for v,k in _grid(prior,64)}


if __name__=='__main__':
    unittest.main()
