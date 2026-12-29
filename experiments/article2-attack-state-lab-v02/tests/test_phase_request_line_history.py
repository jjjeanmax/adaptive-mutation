import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_line_history import LineHistory
from phase_request_denial_classes import DEPTH, GAP


class TestHistory(unittest.TestCase):
    def setUp(self):
        self.engine = LineHistory()
        self.at = self.number = 0
        self.key = 'a'
        self.ack = ()

    def step(self, op, status=200, site=0, dt=10, change=False):
        self.at += dt
        self.number += 1
        token = 'r'+str(self.number)
        call = Call(token,self.key,'POST' if op=='O' else 'GET',site,
                    {'O':3,'C':2,'D':1,'?':0}[op])
        reply = self.engine.issue(25,self.at,call,self.ack if dt else (),changed=change)
        opened = op=='O'
        if opened and status==200:
            self.key += 'x'
        self.engine.close(Result(token,self.key,status,False),
                          status==200 if opened else None,verified=opened)
        self.ack = (Seen(token,self.key,self.at+1),)
        self.assertFalse(self.engine.stopped)
        return reply

    def unchanged(self):
        self.step('O')
        self.assertEqual(self.step('C'),(25,)*8)
        self.assertEqual(self.step('C'),(25,)*8)

    def test_coarse_clock_across_sites(self):
        self.step('C',401)
        self.step('D',site=1,dt=0)
        self.step('O',401)
        self.unchanged()
        self.step('O')
        self.assertEqual(self.step('C')[-1],1)

    def test_gap_before_opening(self):
        self.step('C',401)
        self.step('O',dt=GAP+1)
        self.assertEqual(self.step('C'),(25,)*8)

    def test_unknown_first_key(self):
        self.engine = LineHistory(complete_start=False)
        self.unchanged()
        self.step('O')
        self.assertEqual(self.step('C')[-1],1)

    def test_reset(self):
        self.step('D',change=True)
        self.unchanged()

    def test_truncated(self):
        for _ in range(DEPTH+1):
            self.step('D')
        self.unchanged()

    def test_full_but_not_truncated(self):
        for _ in range(DEPTH):
            self.step('D')
        self.step('O')
        self.assertEqual(self.step('C')[-1],1)

    def test_unknown_on_this_service(self):
        self.step('?',401)
        self.unchanged()

    def test_unknown_on_other_service(self):
        self.step('?',401,site=1)
        self.step('O')
        self.assertEqual(self.step('C')[-1],1)

    def test_invalid_key(self):
        invalid = Call('r',[], 'GET',0,2)
        self.assertEqual(self.engine.issue(25,100,invalid),(25,)*8)
        self.assertTrue(self.engine.stopped)
