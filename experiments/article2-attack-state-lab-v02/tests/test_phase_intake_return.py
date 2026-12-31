import unittest

from phase_accepted_use import Key, Scope, Reservation, INSIDE, UNKNOWN, UNDECIDED
from phase_intake_return import Snapshot, Context, project

A = Scope(Key(3,4,5,6),17,4,28,44)
B = A._replace(account=18)
S = Snapshot(Reservation(A,9,(87,64)), (A,), ((87,True),(64,False)))
C = Context(801,S)
R = (801,3,4,5,6,17,4,28,44,9,87)


class ReturnedRow(unittest.TestCase):
    def test_correct(self):
        for root, mask in ((87,16),(64,1)):
            e = project(C,S,R[:-1]+(root,))
            self.assertEqual((e.scope,e.by_operation,e.by_reservation), (INSIDE,17,mask))
            self.assertEqual(e.by_scope_only,17)
            self.assertFalse(e.automatic_defender_action_authorized)

    def test_every_field(self):
        for j in range(len(R)):
            for bad in [True, -1, 0, '5', 1.0, None]:
                self.assertEqual(project(C,S,R[:j]+(bad,)+R[j+1:]),UNKNOWN)
            if j<10:
                self.assertEqual(project(C,S,R[:j]+(R[j]+1,)+R[j+1:]),UNKNOWN)

    def test_corrupted_allowlist(self):
        for owners in [(B,), (), None, (B,A)]:
            e=project(C,S._replace(allowed=owners),R)
            self.assertEqual((e.scope,e.by_reservation),(UNDECIDED,16))

    def test_missing_and_changed_roles(self):
        for ledger in [None, (), ((87,False),(64,True)), ((87,True),),
                       ((87,1),(64,False)), S.roots[::-1]]:
            e=project(C,S._replace(roots=ledger),R)
            self.assertEqual((e.scope,e.by_reservation),(INSIDE,17))
        for keys in [(87,), (87,65), (87,87), None]:
            bad = S._replace(reservation=S.reservation._replace(roots=keys))
            self.assertEqual(project(C,bad,R).by_reservation,17)

    def test_stale(self):
        self.assertEqual(project(C,S._replace(reservation=S.reservation._replace(scope=B)),R),UNKNOWN)
        for record in [None, R[:-1], list(R), R+(3,)]:
            self.assertEqual(project(C,S,record),UNKNOWN)

    def test_common_cause(self):
        # Both views can be wrong at once. No authentication is inferred from equality.
        changed = S._replace(roots=((87,False),(64,True)))
        self.assertEqual(project(Context(801,changed),changed,R).by_reservation,1)
        for ledger in [((87,True),(87,False)), ((87,True),), ((87,True),(64,0))]:
            bad=S._replace(roots=ledger)
            self.assertEqual(project(Context(801,bad),bad,R).by_reservation,17)
