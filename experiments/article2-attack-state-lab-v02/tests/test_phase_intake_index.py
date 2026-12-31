import unittest

from phase_accepted_use import (Claim, Key, Reservation, Scope, INSIDE, UNDECIDED,
                                UNKNOWN)
from phase_intake_index import Manifest, Intake, Receipt

S = Scope(Key(8,3,5,1),20,4,91,36)
C = Claim(S,48)
M = Manifest(77,C,1,2,2)
R = Reservation(S,48,(5,6))
E = ((5,False),(6,True))
T = Receipt(77,C,6)


def make(reservation=R, accounts=(S,), ledger=E, manifest=M):
    return Intake(manifest, reservation, accounts, ledger)


class IntakeTests(unittest.TestCase):
    def test_partial_reservation(self):
        for choices in [(5,), (5,5), (True,6), None]:
            for root in (None,5,6):
                x = make(R._replace(roots=choices)).take(T._replace(charged=root))
                self.assertEqual((x.scope,x.by_reservation), (INSIDE,17))

    def test_partial_authority(self):
        self.assertEqual(make(accounts=()).take(T).scope, UNDECIDED)
        for ledger in [E[:-1], (E[0],E[0]), (E[1],E[1]), None]:
            self.assertEqual(make(ledger=ledger).take(T).by_reservation, 17)

    def test_identity(self):
        for receipt in [T._replace(execution=76),T._replace(execution=True),
                        T._replace(charged=False), T._replace(charged=9),
                        T._replace(claim=C._replace(slot=49))]:
            self.assertEqual(make().take(receipt), UNKNOWN)
        self.assertEqual(make(manifest=M._replace(execution=78)).take(T), UNKNOWN)
        self.assertEqual(make(manifest=M._replace(claim=(S,48))).take(T), UNKNOWN)

    def test_one_shot(self):
        for charged, mask in [(None,17),(5,1),(6,16)]:
            obj = make()
            receipt = T._replace(charged=charged)
            result = obj.take(receipt)
            self.assertEqual(result.by_reservation, mask)
            self.assertEqual(result.by_operation,17)
            self.assertFalse(result.automatic_defender_action_authorized)
            self.assertEqual(obj.take(receipt),UNKNOWN)

    def test_counts_are_not_authentication(self):
        changed = ((5,True),(6,False))
        self.assertEqual(make(ledger=changed).take(T).by_reservation,1)
