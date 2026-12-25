from itertools import product
import unittest

from phase_first_row import ALL, DUE_NS, Assignment, Effect, Estimates, FirstRow, Invocation


KEY = Invocation('s', 'a', 1, 'key')
PLAN = Assignment(KEY, 'v1', 1, 15)
ACTUAL = PLAN._replace(available=19)
OBS = Effect(0, 1, 2, 20, 21)


def result(plan=PLAN, actual=ACTUAL, effect=OBS, received=22, *, complete=True, exercise=True):
    return FirstRow(plan, exercise=exercise).observe(actual, effect, received, complete=complete)


class TestPreassigned(unittest.TestCase):
    def test_six_categories_and_unpacking(self):
        for h, owner, receiver, eager in product(range(1,6), range(3), range(3), (0,1)):
            mask = 3 if eager else (1,2,1,0,2)[h-1]
            kind = (1,2,2,3,4)[h-1]
            a = PLAN._replace(recipient=owner)
            x = result(a, a, OBS._replace(receiver=receiver, fields=mask, kind=kind))
            label = 0 if owner == receiver else h
            ambiguous = label in (2,3)
            self.assertEqual(x.estimates.shape, (2,3) if ambiguous else (label,))
            self.assertEqual(x.estimates.full, (2,3) if eager and ambiguous else (label,))

    def test_missing_and_different_bindings(self):
        for key in (KEY._replace(serial=True), KEY._replace(call='other'),
                    KEY._replace(serial=2), KEY._replace(task='b'), KEY._replace(session='x')):
            self.assertEqual(result(actual=ACTUAL._replace(key=key)).estimates, Estimates())
        for wrong in (None, ACTUAL._replace(version='v2'), ACTUAL._replace(recipient=0),
                      ACTUAL._replace(recipient=True), ACTUAL._replace(available=20)):
            self.assertEqual(result(actual=wrong).estimates, Estimates())
        for plan in (None, PLAN._replace(version=' '), PLAN._replace(available=20)):
            self.assertEqual(result(plan=plan).estimates, Estimates())

    def test_common_fault_is_not_detectable(self):
        a = PLAN._replace(recipient=OBS.receiver)
        self.assertEqual(result(a,a).estimates.full, (0,))
        self.assertEqual(result().estimates.full, (3,))

    def test_lost_or_inconsistent(self):
        for e in (None, OBS._replace(fields=None), OBS._replace(fields=0),
                  OBS._replace(kind=True), OBS._replace(receiver=False),
                  OBS._replace(observed=19), OBS._replace(observed=23)):
            self.assertEqual(result(effect=e).estimates, Estimates())
        self.assertEqual(result(complete=1).estimates, Estimates())
        self.assertEqual(result(exercise=False).estimates, Estimates())

    def test_spent(self):
        bank = FirstRow(PLAN, exercise=True)
        for actual in (None, ACTUAL):
            self.assertEqual(bank.observe(actual, OBS, 22, complete=True).estimates, Estimates())

    def test_deadline(self):
        reading = result()
        self.assertEqual(FirstRow.delivered(reading,20,22,20+DUE_NS-1).full, (3,))
        for at in (21,20+DUE_NS,False):
            self.assertEqual(FirstRow.delivered(reading,20,22,at).full, ALL)
        self.assertEqual(result(received=20+DUE_NS).estimates, Estimates())

    def test_no_claim_outside_the_exercise(self):
        bank = FirstRow(PLAN)
        self.assertEqual(bank.observe(ACTUAL, OBS, 22, complete=True).estimates, Estimates())
