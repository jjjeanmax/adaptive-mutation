import unittest

from phase_request_exclusions import Calibration
from phase_request_intake369 import Intake, Inbox
from test_phase_request_channel import build


class IntakeTest(unittest.TestCase):
    def test_role_free_scopes(self):
        seed = build()
        w = Intake(seed, Calibration().freeze())
        with self.assertRaises(ValueError):
            w.issue('GET','D')
        w.begin()
        self.assertEqual(w.issue('GET','C'),(1,)*4)
        with self.assertRaises(ValueError):
            w.close()
        w.finish(200)
        w.close()
        w.begin()
        self.assertEqual(w.issue('GET','D'),(34,34,10,10))
        w.finish(200)
        w.close()

    def test_fixed_erasures(self):
        source = build()
        w = Intake(source,Calibration().freeze())
        w.begin()
        ref = source.stream()
        for i in range(70):
            op = 'C' if i%2 else 'D'
            self.assertEqual(w.issue('GET',op)[3],ref.issue(i,'GET',op))
            w.finish(200)
            ref.finish(None if (i+13)%32<4 else 200)
        w.close()

    def test_unknown_wrong_or_reused_ticket(self):
        box = Inbox()
        route = ('A','GET','/info')
        a = box.post(route,(1,1,1,1))
        b = box.post(route,(2,2,2,2))
        self.assertIsNone(box.receive(None,route))
        self.assertIsNone(box.receive(a,('B','GET','/info')))
        self.assertIsNone(box.receive(a,route))
        self.assertEqual(box.receive(b,route)[0],(2,2,2,2))
        self.assertIsNone(box.receive(b,route))
        self.assertTrue(box.empty())

    def test_invalid_claims(self):
        box = Inbox()
        for estimates in [(0,)*4,(64,)*4,(1,),[1,2,3,4]]:
            with self.assertRaises(ValueError):
                box.post(('A','GET','/'),estimates)
