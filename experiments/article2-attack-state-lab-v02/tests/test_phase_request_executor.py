import unittest
from phase_request_history import ALL, Query, Estimate, LIMIT
from phase_request_executor import Checkpoint
from phase_request_preview import Proposal


class Lifetime(unittest.TestCase):
    def test_expiry_delayed_and_duplicate(self):
        q = Query('c','line',77,'GET')
        a = Proposal(q,1,Estimate(4))
        h = Checkpoint(q,1)
        self.assertEqual(h.take(a,2,3),4)
        self.assertEqual(h.take(a,2,4),ALL)
        h = Checkpoint(q,1)
        h.close()
        self.assertEqual(h.take(a,2,3),ALL)
        for packet in (None,a._replace(at=0),a._replace(at=True),a._replace(query=q._replace(request='d'))):
            h = Checkpoint(q,1)
            self.assertEqual(h.take(packet,2,3),ALL)
            self.assertEqual(h.take(a,2,4),ALL)
        for now in (1,1+LIMIT,False):
            self.assertEqual(Checkpoint(q,1).take(a,2,now),ALL)
