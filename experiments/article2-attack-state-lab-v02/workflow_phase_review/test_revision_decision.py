"""Compare the prospective explanation set to all sealed-design behaviours."""
from collections import defaultdict
from itertools import permutations
import unittest

from . import revision_decision as d, test_revision as sim
from .change_trial.eve_revision_peer import selection


class RoleDecisionTests(unittest.TestCase):
    def test_exact_conditional_union_every_observable_prefix(self):
        support = defaultdict(set)
        for block in range(6):
            for role in d.PHASES:
                for lag in (('key','value') if block in (1,2) and role=='q0' else (None,)):
                    truth = dict(index=block*81,phase=role,lag=lag)
                    for schedule in permutations(range(3)):
                        grants = (schedule[0],)*3 if block==3 else schedule
                        trace = []
                        for n,g in enumerate(grants,1):
                            trace.append((g,*selection(truth, grants[:n])))
                            support[tuple(trace)].add(role)
        self.assertEqual(len(support),69)
        for prefix,expected in support.items():
            self.assertEqual(set(d.explanations(prefix)),expected,prefix)

    def test_lag_does_not_authorize_delivery(self):
        key = sim.key()
        ob = d.RevisionDecision(key)
        for i,triple in enumerate(((1,1,1),(2,1,2),(0,2,0)),1):
            result = ob.update(i,*sim.packets(key,i,*triple),10*i+6)
        self.assertEqual(result,dict(phases=['q0'],hypothesis=['q0'],scope='outside',row_matches=False))

    def test_no_inheritance_from_an_approved_first_operation(self):
        key = sim.key()
        ob = d.RevisionDecision(key)
        first = ob.update(1,*sim.packets(key,1,0,0,0),16)
        self.assertTrue(first['row_matches'])
        self.assertEqual(first['phases'],list(d.PHASES))
        ob.update(2,*sim.packets(key,2,1,1,1),26)
        third = ob.update(3,*sim.packets(key,3,2,0,2),36)
        self.assertEqual(third['phases'],['q3'])
        self.assertFalse(third['row_matches'])
        self.assertEqual(d.explanations([(0,0,0),(1,0,1),(2,0,2)]),('q0','q3'))

    def test_no_evidence_or_out_of_family_yields_no_unique_phase(self):
        key = sim.key()
        ob = d.RevisionDecision(key)
        for i in range(1,4):
            batch = sim.packets(key,i,0,0,0)
            if i==1:
                batch[2] = None
            answer = ob.update(i,*batch,i*10+6)
            self.assertEqual(answer['scope'],'unverified')
            self.assertFalse(answer['row_matches'])
            self.assertEqual(answer['phases'],list(d.PHASES))
        self.assertEqual(d.explanations([(0,1,2)]),d.PHASES)
