import unittest

from phase_accepted_use import (ALL, INSIDE, OUTSIDE, UNDECIDED, UNKNOWN, Claim,
                                Key, Observer, Reservation, Scope, prepare)

KEY = Key(9, 1, 5, 1)
A = Scope(KEY, 45, 3, 10, 23)
B = A._replace(destination=20, account=27)
C = A._replace(account=27)
ROOTS = ((101, False), (102, True))


def book(s=A):
    return Reservation(s, 71, (101,))


def run(s=A, owners=(A,B), roots=ROOTS, choices=(101,)):
    r = book(s)._replace(roots=choices)
    return prepare(r, owners, roots)[1]


class AcceptedUseTests(unittest.TestCase):
    def test_not_cartesian(self):
        self.assertEqual(run(C).scope, OUTSIDE)
        self.assertEqual(run(C, (A,B,C)).scope, INSIDE)
        self.assertEqual(run(owners=()).scope, OUTSIDE)
        self.assertEqual(run(owners=None).scope, UNDECIDED)

    def test_exclusivity_requires_complete_ledger(self):
        for choices in [(), (101,105), (101,102), (True,), ('x',)]:
            self.assertEqual(run(choices=choices).by_reservation, 9)
        for ledger in [None, (), ROOTS+((101, True),), ((101,1),)]:
            self.assertEqual(run(roots=ledger).by_reservation, 9)

    def test_permission_and_role_are_orthogonal(self):
        for op in range(1,6):
            s = A._replace(operation=op)
            for owners in [(), (s,)]:
                for r, truth in [(101,1),(102,1<<op)]:
                    result = run(s, owners, choices=(r,))
                    self.assertEqual(result.by_operation, 1 | (1 << op))
                    self.assertEqual(result.by_reservation, truth)
                    self.assertFalse(result.automatic_defender_action_authorized)

    def test_missing_and_stale_snapshots(self):
        self.assertEqual(run(owners=(A,B._replace(reference=8))).scope, UNDECIDED)
        self.assertEqual(run(owners=(B._replace(key=Key(9,2,5,1)),)).scope, UNDECIDED)
        self.assertEqual(run(roots=None).by_reservation, 9)
        for bad in [True, -1, 0, 6, 1.5]:
            self.assertIsNone(prepare(book(A._replace(operation=bad)), (), ROOTS))

    def test_attempt_and_scope_binding(self):
        for c in [Claim(A, 72), Claim(B, 71), Claim(C, 71), Claim(A, True),
                  Claim(A._replace(operation=2), 71), Claim(A._replace(reference=46),71),
                  Claim(A._replace(key=Key(9,1,5,2)), 71)]:
            obs = Observer()
            obs.publish(book(), (A,), ROOTS)
            self.assertEqual(obs.accept(c), UNKNOWN)

    def test_reversion(self):
        obs = Observer()
        s = A._replace(key=Key(9,1,7,1))
        obs.publish(book(), (A,), ROOTS)
        obs.cancel(Key(9,1,6,1))
        obs.publish(book(), (A,), ROOTS)
        self.assertEqual(obs.accept(Claim(A,71)), UNKNOWN)
        obs.publish(book(s), (s,), ROOTS)
        obs.cancel(KEY)
        self.assertEqual(obs.accept(Claim(A,71)), UNKNOWN)
        self.assertEqual(obs.accept(Claim(s,71)).scope, INSIDE)
        self.assertEqual(obs.accept(Claim(s,71)), UNKNOWN)

    def test_no_retroactive_answers(self):
        for initial in ['cancel', 'claim', 'duplicate']:
            obs = Observer()
            if initial == 'cancel':
                obs.cancel(KEY)
            if initial == 'claim':
                self.assertEqual(obs.accept(Claim(A,71)), UNKNOWN)
            if initial == 'duplicate':
                obs.publish(book(), (A,), ROOTS)
            obs.publish(book(), (A,), ROOTS)
            self.assertEqual(obs.accept(Claim(A,71)), UNKNOWN)

    def test_corrupt_or_absent_claim(self):
        for c in [None, (), Claim(None,71), Claim(A._replace(key=(9,1,5,1)),71)]:
            obs = Observer()
            obs.publish(book(), (), ROOTS)
            self.assertEqual(obs.accept(c), UNKNOWN)
            self.assertEqual(UNKNOWN.by_reservation, ALL)
