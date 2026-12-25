"""An omitted call can only affect the lineage named by trusted links."""
import unittest
from gap165 import replay, ALL
from phase_request_series import Intake, Query, Link


def item(j, method='GET', key='a', after=None, service=1):
    return j, Intake(Query(str(j), key, 0, method), service), Link(str(j), after or key)


class Stub:
    def infer(self, history, repeated):
        return 2 if repeated else 1


class TestGap(unittest.TestCase):
    def chain(self, final_service):
        return [[item(0,after='b'), item(1,key='c')],
                [item(2,key='b')], [item(3,'POST','b',service=2)],
                [item(4,key='b')], [item(5,'POST','b',service=final_service)]]

    def test_follow_rotated_key_and_keep_peer(self):
        rows = list(replay(self.chain(2), [1]*6, Stub()))
        self.assertEqual(rows[:2], [('missing',0,ALL,False), ('peer',1,1,False)])
        self.assertEqual(rows[2], ('after',2,ALL,True))
        self.assertEqual(rows[3:6], [('after',3,ALL,False), ('after',4,ALL,False),
                                     ('after',5,2,False)])

    def test_no_proof_of_recurrence(self):
        rows = list(replay(self.chain(3), [1]*6, Stub()))
        self.assertIn(('after',5,3,False), rows)

    def test_single_service_stays_open(self):
        groups = self.chain(1)
        groups[2] = [item(3,'POST','b')]
        rows = list(replay(groups, [1]*6, Stub()))
        self.assertIn(('after',5,ALL,False), rows)

    def test_singletons_are_not_omission_trials(self):
        self.assertEqual(list(replay([[item(0)], [item(1)]], [1,2], Stub())), [])
