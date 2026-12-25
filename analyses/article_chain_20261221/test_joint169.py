"""Synthetic tests for the conservative use of joint observations."""
import joint169_check as alternate
import itertools
import unittest

import joint169 as j
from joint169_score import contrast, meets

A = ('User', '1')
B = ('Machine', '1')
C = ('File', '1')
D = ('User', '2')


def observation(*items):
    return j.pc.Observation(('first',), frozenset(items))


class PairHistory(unittest.TestCase):
    def test_equal_times_and_separate_cases(self):
        both = frozenset((A,B))
        index = j.Index()
        self.assertEqual(index.observe(0,[frozenset([A]),frozenset([B])])[0].state,j.TOO_FEW)
        batch = index.observe(1,[both,both])
        self.assertEqual([x.state for x in batch],[j.SEPARATE,j.SEPARATE])
        self.assertEqual(index.observe(2,[both])[0].state,j.JOINT)
        with self.assertRaises(ValueError):
            index.observe(2,[both])

    def test_same_kind_does_not_count(self):
        index = j.Index()
        index.observe(1,[frozenset((A,D)),frozenset((B,))])
        result = index.observe(2,[frozenset((A,D)),frozenset((A,D,B))])
        self.assertEqual([x.state for x in result],[j.TOO_FEW,j.SEPARATE])
        self.assertEqual(result[1].counts[0],(2,2))

    def test_strict_lag_and_omissions(self):
        both = frozenset((A,B))
        index = j.Index(5)
        index.observe(10,[both],{0})
        index.observe(11,[both])
        self.assertEqual(index.observe(16,[both])[0].state,j.NEW)
        self.assertEqual(index.observe(17,[both])[0].state,j.JOINT)

    def test_only_within_organization(self):
        inp = {3:[(0,1,observation(A,B)),(1,2,observation(A,B))],
               4:[(2,3,observation(A,B))],2:[(2,3,observation(A,B))]}
        codes = j.encode(inp)
        self.assertEqual(codes[3,2][0].state, j.JOINT)
        self.assertEqual(codes[4,3][0].state, j.NEW)
        self.assertNotIn((2,3),codes)
        self.assertEqual(j.encode({k:v[::-1] for k,v in inp.items()}),codes)

    def test_brute_force_all_small_subsets(self):
        pool = (A,B,C,D)
        sets = [frozenset(s) for i in range(5) for s in itertools.combinations(pool,i)]
        for one,two in itertools.product(sets,repeat=2):
            index = j.Index()
            index.observe(0,[one,two])
            for obs,value in zip(sets,index.observe(1,sets),strict=True):
                count = lambda s: len({kind for kind,_ in s})
                if count(obs)<2:
                    want = j.TOO_FEW
                elif count(obs & (one|two)) < 2:
                    want = j.NEW
                elif max(count(obs & x) for x in (one,two)) < 2:
                    want = j.SEPARATE
                else:
                    want = j.JOINT
                self.assertEqual(value.state,want)

    def test_grouped_comparisons(self):
        # Two TP marked separate, one TP joint, one BP separate, three BP joint.
        keys = [(3,i) for i in range(7)] + [(4,0)]
        grades = dict(zip(keys,[1,1,1,0,0,0,0,1],strict=True))
        cells = dict.fromkeys(keys, 'identical')
        seen = dict(zip(keys,[2,2,3,2,3,3,3,3],strict=True))
        result = contrast(grades,cells,seen)
        self.assertEqual([result[k] for k in ('higher','lower','equal','all')],[6,1,5,12])
        self.assertEqual([result[k] for k in ('disjoint_before','disjoint_after')],[3,2])
        self.assertTrue(result['passed'])

    def test_no_refit_and_thresholds(self):
        with self.assertRaises(ValueError):
            j.sealed({}, {}, {}, {(4,1):j.TP})
        for mask in (1,2):
            for state in range(4):
                self.assertEqual(j.select(mask,state),mask)
        self.assertEqual([j.select(3,s) for s in range(4)],[3,3,2,1])
        old = {k:[15,1,4] for k in ('tp','bp')}
        self.assertTrue(meets({k:[16,1,3] for k in old},old))
        self.assertFalse(meets({k:[17,2,1] for k in old},old))
        self.assertFalse(meets(old,old))

    def test_reference_projection(self):
        def event(at, objects, role='TruePositive'):
            return alternate.alt.Case(at, {1}, set(objects), role)
        records = [event(0, [A,B], 'FalsePositive'),event(1, [A,C]),event(1,[B,C]),
                   event(2,[A,C]),event(2,[B,C]),event(3,[A,B,C])]
        codes = [x[3] for x in alternate.rows(records,{B})]
        self.assertEqual(codes,[0,1,0,3,0,3])
        codes = [x[3] for x in alternate.rows(records,set())]
        self.assertEqual(codes,[1,1,1,3,3,3])

    def test_contradictions_are_not_disjoint_pairs(self):
        c = alternate.Counter({('tp',2):2,('tp',3):1,('bp',2):1,('bp',3):3})
        out = alternate.summary({'one':c})
        self.assertEqual((out['all'],out['pairs'],out['higher'],out['lower']),(12,3,6,1))
