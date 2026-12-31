from itertools import permutations, product
import unittest

from phase_execution411 import Execution
from phase_roster411 import Pending, Scope, Notice, Applied, UNKNOWN


S = Scope(4, 17, 7, 11, 13, (33, 21))


def trial(s=S, closed=True):
    return Execution(s, (8, 1), closed=closed)


class ExecutionTests(unittest.TestCase):
    def test_equivalent_on_all_revision_transitions(self):
        for jobs in permutations(S.jobs):
            s = S._replace(jobs=jobs)
            for x,y in product((1,2,3), repeat=2):
                previous = Pending(s, (8, 1), closed=True)
                def subset(bits):
                    return frozenset(j for n,j in enumerate(jobs) if bits & (1<<n))
                previous.observe(Notice(s,1,subset(x)))
                current = subset(y)
                revision = 1 + (x != y)
                if x != y:
                    previous.observe(Notice(s,revision,current))
                expected = previous.receive(Applied(s,revision,len(current)))
                new = trial(s)
                row = (*s[:5],revision,len(current),min(current))
                self.assertEqual(new.receive(row), expected)
                self.assertTrue(new.matches(s, revision))
                self.assertFalse(new.matches(s, revision+1))
                self.assertFalse(new.matches(s, None))
                self.assertFalse(expected.automatic_defender_action_authorized)
                self.assertEqual(new.receive(row), UNKNOWN)

    def test_missing_and_mismatched(self):
        row = S[:5]+(2,1,21)
        for i in range(8):
            for bad in [None,True,0,-1,'',float(row[i])]:
                self.assertEqual(trial().receive(row[:i]+(bad,)+row[i+1:]),UNKNOWN)
        for i in range(5):
            self.assertEqual(trial().receive(row[:i]+(999,)+row[i+1:]),UNKNOWN)
        for last in ((3,21),(2,33),(1,901),(0,21)):
            self.assertEqual(trial().receive(row[:-2]+last),UNKNOWN)
        self.assertEqual(trial(closed=False).receive(row),UNKNOWN)

    def test_approval_is_separate(self):
        p = trial()
        self.assertFalse(p.matches(S,2))
        out = p.receive(S[:5]+(2,1,33))
        self.assertEqual(out.must,1)
        self.assertFalse(p.matches(S,3))
        self.assertFalse(p.matches(S._replace(recipient=24),2))
        self.assertFalse(p.matches(S._replace(jobs=(33,45)),2))

    def test_counterexample_outside_closed_roster(self):
        # Actual jobs 21,47 have the same size and minimum as jobs 21,33.
        row = S[:5]+(3,2,21)
        self.assertEqual(trial().receive(row).must,3)
        self.assertEqual(trial(closed=False).receive(row),UNKNOWN)

    def test_preconditions(self):
        for bad in ((7,7), (0,4), (True,2), (25,70,80)):
            with self.assertRaises(ValueError):
                trial(S._replace(jobs=bad))
        for bad in ((1,0),(7,64),(9,True)):
            with self.assertRaises(ValueError):
                Execution(S,bad,closed=True)
