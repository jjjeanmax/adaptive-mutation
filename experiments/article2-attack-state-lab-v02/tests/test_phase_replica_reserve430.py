import unittest
from phase_replica_need428 import Need
from phase_replica_reserve430 import Issuance, issue


class TestIssue(unittest.TestCase):
    basis = Issuance(Need(2,(1,1),(2,3),(2,3),True),(1,3),(1,3))

    def test_packet_independent_of_current_owner(self):
        self.assertEqual(issue(self.basis), (True,)*5)
        transferred = self.basis._replace(current=(2,0))
        self.assertEqual(issue(transferred), (True,True,False,False,False))
        self.assertEqual(issue(transferred._replace(grant=None)),(None,True,False,False,False))

    def test_partial_and_absent(self):
        partial = self.basis._replace(need=self.basis.need._replace(replicas=(2,1)),
                                      current=(1,1),grant=(1,1))
        self.assertEqual(issue(partial), (False,True,True,True,False))
        self.assertEqual(issue(partial._replace(current=(1,2))), (False,True,True,True,True))
        for bad in (None, (1,True), (False,1), (0,1), (1,4)):
            self.assertEqual(issue(partial._replace(current=bad)),(None,)*5)
