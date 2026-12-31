import unittest

from phase_paired416 import (SCALE, THRESHOLD, Trail, contrast, decisions,
                             features, refine)


def sample(scale=1):
    g = (frozenset({(1, True, 2), (2, False, 2)}),)
    a, b = Trail(g), Trail(g)
    for profile, tick, options in [
            (a, 2, {(1, 200)}), (b, 3, {(1, None)}),
            (a, 5, {(2, 404)}), (a, 7, {(2, 404)}),
            (b, 11, {(2, None), (1, 200)})]:
        profile.finish(options)
        profile.mark(tick*scale)
    return a, b


class Paired(unittest.TestCase):
    def test_scale_and_orientation(self):
        def row(factor, flip):
            profiles = sample(factor)
            order = tuple(x ^ flip for x in (1, 0, 0, 1))
            return tuple(features(profiles[::1-2*flip], order, factor*19, 2))
        self.assertEqual(row(1,0), row(10**9,0))
        self.assertEqual(row(1,0), row(1,1)[::-1])

    def test_history(self):
        a,b = sample()
        self.assertEqual(a.run, 2)
        self.assertEqual(b.run, 0)
        self.assertEqual(b.symbols[0], (6,4))
        self.assertEqual(b.symbols[1], (2,2))
        self.assertEqual(a.age(12), (5, 2/3))
        with self.assertRaises(ValueError):
            b.age(7)

    def test_cold_and_unseen(self):
        a,b = sample()
        cold = Trail(tuple(a.fixed.possible))
        x,y = features((cold,b),(1,),12,1)
        self.assertEqual(x[-3:-1], (-1,-1))
        self.assertEqual(y[-1], -1)
        self.assertEqual(len(x), len(y))
        for i in range(20):
            b.mark(12+i)
        self.assertEqual(len(b.intervals), 16)

    def test_threshold(self):
        self.assertEqual(contrast(.95,.05), THRESHOLD)
        self.assertEqual(contrast(.06,.98), -contrast(.98,.06))
        self.assertEqual(refine((2,8),[SCALE,THRESHOLD]),(2,8))
        self.assertEqual(refine((2,8),[SCALE,THRESHOLD+1]),(2,0))
        self.assertEqual(refine((2,8),[-SCALE,SCALE]),(2,8))
        self.assertEqual(refine((2,0),[-SCALE,-SCALE]),(2,0))
        with self.assertRaises(ValueError):
            contrast(float('nan'), 0)

    def test_guard_and_consensus(self):
        v = (0, SCALE, SCALE, SCALE)
        out, p = decisions((16,1),v)
        rev, q = decisions((1,16),tuple(-x for x in v))
        self.assertEqual(out, ((16,0),(16,1),(16,1),(16,1),(16,0)))
        self.assertEqual(out,tuple(x[::-1] for x in rev))
        self.assertEqual(p,tuple(1-x for x in q))
        self.assertEqual(decisions((1,3), (0,0,-1,-1))[0][-1], (0,3))
        with self.assertRaises(ValueError):
            decisions((1,1),(1,1))
