from fractions import Fraction
from itertools import product
from random import Random
from unittest import TestCase
import phase_revealed_choice as z


def event(i, selected, **kw):
    base = z.Commit(b'a', i, 100+i,
                    (z.Option(0,0,0), z.Option(4,3,0), z.Option(5,0,3)),
                    frozenset((0,1,2)), selected)
    return base._replace(**kw)


def read(*a, **kw):
    return z.infer(a, b'a', 200, **kw)


class TestRevealed(TestCase):
    def test_selected(self):
        self.assertEqual(read(event(0,1)).roles, z.CATALOG)
        self.assertEqual(read(event(0,2)).roles, z.VALUE)
        self.assertEqual(read(event(0,0)).roles, z.TRIPLE)
        self.assertEqual(read(event(0,2,accepted=frozenset((2,)))).roles,z.TRIPLE)

    def test_validation(self):
        for rec in (event(0,False),event(0,-1),event(0,3),event(False,1),
                    event(0,1,accepted=frozenset((0,))),event(0,1,scope=b'b'),
                    event(0,1,offers=(z.Option(-1,0,0),z.Option(1,1,0))),
                    event(0,1,accepted=frozenset((1,3))),event(0,1,received=-1)):
            self.assertEqual(read(rec).roles,z.TRIPLE)

    def test_bad_arguments(self):
        for kw in (dict(errors=True),dict(errors=-1),dict(varying=2),dict(loss=-1)):
            self.assertEqual(read(event(0,1),**kw).reason,'input')
        self.assertEqual(z.infer((event(0,1),), b'', 200).roles,z.TRIPLE)

    def test_not_yet_visible(self):
        a = event(0,1)
        self.assertEqual(read(a,event(1,2,received=200,scope=b'b')),read(a))
        self.assertEqual(read(event(1,2,received=201)),read())

    def test_conflict(self):
        a, b = event(0,1), event(1,2)
        self.assertEqual(read(a,b).reason,'inconsistent')
        self.assertEqual(read(a,b,errors=1).roles,z.CATALOG|z.VALUE)
        self.assertEqual(read(a,b,event(2,2),errors=1).roles,z.VALUE)

    def test_epoch(self):
        self.assertEqual(read(event(0,1),event(1,2,scope=b'b')).reason,'binding')
        self.assertEqual(read(event(0,1),event(0,1)).reason,'order')
        self.assertEqual(read(event(1,1),event(2,2,received=99)).reason,'order')

    def test_cost_ranges(self):
        a = event(0,1,offers=(z.Option(0,0,0),z.Option(7,3,0),z.Option(10,0,0)))
        self.assertEqual(z.feasible(a,1,0),(Fraction(7,3),8))
        b = a._replace(number=1,chosen=0)
        self.assertEqual(read(a,b,loss=0).roles,z.CATALOG)
        c = b._replace(offers=event(0,1).offers)
        self.assertEqual(read(a,c,loss=0).reason,'inconsistent')
        self.assertEqual(read(a,c,loss=0,varying=True).roles,z.CATALOG)

    def test_tied_bounds(self):
        self.assertTrue(z.explains([(1,2),(2,3),None],1,False))
        self.assertFalse(z.explains([(1,2),(3,4),None],1,False))

    def test_order_and_capacity(self):
        self.assertEqual(read(*[event(i,1) for i in range(64)]).roles,z.CATALOG)
        self.assertEqual(read(*[event(i,1) for i in range(65)]).reason,'capacity')

    def test_no_production_narrowing(self):
        for prior in range(1,64):
            e=read(event(0,1))
            self.assertEqual(e.phases(prior),prior|z.TRIPLE)
            self.assertEqual(e.phases(prior,closed_trial=True),z.CATALOG)
        self.assertEqual(read().phases(0),z.ALL)

    def test_all_small_choices_against_direct_enumeration(self):
        # If all feature differences are <=3 then a maximizing interval
        # contains a multiple of 1/6, even if it is a single point.
        rng=Random(51380)
        for _ in range(40):
            logs=[]
            for j in range(4):
                opts=tuple(z.Option(rng.randrange(9),rng.randrange(4),rng.randrange(4))
                           for i in range(3))
                logs.append(event(j,rng.randrange(3),offers=opts))
            for errors,vary in product((0,1),(True,False)):
                mask=0
                for axis,bit in enumerate((1,8,32)):
                    losses=[]
                    for row in logs:
                        seq=[]
                        for weight in range(6,49):
                            u=[(p[axis]*weight if axis else 0)-6*p.cost for p in row.offers]
                            seq.append(max(u)-u[row.chosen]>6)
                        losses.append(seq)
                    wrong=(sum(map(all,losses)) if vary else min(map(sum,zip(*losses))))
                    if wrong<=errors:
                        mask|=bit
                got=read(*logs,errors=errors,varying=vary)
                self.assertEqual(got.roles,mask or z.TRIPLE)
                self.assertEqual(got.reason=='inconsistent',not mask)
