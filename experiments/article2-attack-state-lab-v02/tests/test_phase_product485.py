from itertools import product
from random import Random
import unittest

from phase_scope467 import ALPHABET
from phase_overlap484c import Early
from phase_product485 import Product


class Small:
    def __init__(self):
        # Rows 0 and 1 differ only through the labels of their successors.
        self.phase = [{'C':(1,1),'G':(2,2)},
                      {'C':(0,1),'G':(2,2)},
                      {'C':(2,8),'G':(0,17)}]
        self.direct = [{'C':(1,1),'G':(2,4)},
                       {'C':(0,1),'G':(2,4)},
                       {'C':(2,1),'G':(0,16)}]
        self.map = {(404,True):1,(404,False):1,(409,False):2}


class TestProduct(unittest.TestCase):
    def setUp(self):
        self.model = Small()
        self.machine = Product(self.model)

    def test_reachability_and_cells(self):
        m = self.machine
        self.assertEqual((m.phase_count,m.direct_count,len(m.table)),(2,2,2))
        self.assertEqual(m.verify(self.model),4)
        self.assertEqual(m.table[0]['G'],(1,False,((2,4,2,4),(2,4,1,1),(2,4,2,2))))

    def test_receipt_multiplicity(self):
        for size in range(4):
            for statuses in product((None,0,200,404,409),repeat=size):
                for a,b in product('CG',repeat=2):
                    lane,ref = self.machine.start(),Early(self.model)
                    for x in (ref,lane):
                        x.completed(409)
                    self.assertEqual(lane.request(a),ref.request(a))
                    for status in statuses:
                        ref.completed(status)
                        lane.completed(status)
                    for op in (b,a,b):
                        self.assertEqual(lane.request(op),ref.request(op))

    def test_isolation(self):
        a,b = self.machine.start(),self.machine.start()
        self.assertEqual(a.request('G'),b.request('G'))
        a.completed(409)
        self.assertEqual(a.request('C'),(8,1,2,2))
        self.assertEqual(b.request('C'),(8,1,8,1))

    def test_bad_values_preserve_pending(self):
        a = self.machine.start()
        a.request('G')
        a.completed(409)
        for k in ('409',409.,True,1,-1,600):
            with self.assertRaises(ValueError):
                a.completed(k)
        for op in ('GG',False,None,[]):
            with self.assertRaises(ValueError):
                a.request(op)
        self.assertEqual(a.request('C'),(8,1,2,2))

    def test_corrupted_cells(self):
        for tag in ('dest','normal','mask'):
            m = Product(self.model)
            t,n,v = m.table[1]['G']
            m.table[1]['G'] = (1-t if tag=='dest' else t,
                               not n if tag=='normal' else n,
                               (v[0],v[2],v[1]) if tag=='mask' else v)
            with self.assertRaises(ValueError):
                m.verify(self.model)

    def test_stale_origin(self):
        for field in ('phase','direct','map'):
            bad = Small()
            if field=='map':
                bad.map[409,True] = 2
            else:
                getattr(bad,field)[1]['C'] = 1,16
            with self.assertRaises(ValueError):
                self.machine.verify(bad)

    def test_invalid_frozen_model(self):
        for x in ((-1,8),(3,1),(0,0),(0,True)):
            bad = Small()
            bad.direct[2]['G'] = x
            with self.assertRaises(ValueError):
                Product(bad)
        bad = Small()
        bad.map[401,True] = 8
        with self.assertRaises(ValueError):
            Product(bad)

    def test_random_full_alphabet(self):
        rng = Random(48503)
        ops = sorted(ALPHABET)
        def automaton(n):
            return [{op:(rng.randrange(n),rng.choice((1,2,3,8,16,32,63)))
                     for op in ops} for _ in range(n)]
        model = Small()
        model.phase,model.direct = automaton(14),automaton(17)
        m = Product(model)
        self.assertEqual(m.verify(model),len(ops)*len(m.table))
        a,b = m.start(),Early(model)
        for _ in range(8000):
            if rng.randrange(3):
                op = rng.choice(ops)
                self.assertEqual(a.request(op),b.request(op))
            else:
                k = rng.choice((None,0,200,409,404))
                a.completed(k)
                b.completed(k)


if __name__=='__main__':
    unittest.main()
