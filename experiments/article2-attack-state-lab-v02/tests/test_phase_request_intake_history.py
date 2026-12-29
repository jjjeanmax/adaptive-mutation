import unittest

from phase_request_arrival import Seen
from phase_request_continuation import Continuation
from phase_request_ingress import Ingress, Grant, Call, Result
from phase_request_intake_history import IntakeHistory


class Model:
    broken = False

    def __init__(self):
        self.mask = 2
        self.closures = []

    def continuation(self, at, q, receipts, **kwargs):
        return Continuation(*(self.mask,)*5)

    def close(self, result, witness=None, **kwargs):
        self.closures.append(result)
        return object() if witness else None


class Tests(unittest.TestCase):
    def setUp(self):
        self.model = Model()
        self.obs = IntakeHistory(Ingress(self.model), {x: [63] for x in 'DCOHJRX'})
        self.open = Call('first', 'a', 'POST', 0, 3)
        self.grant = Grant('first', 'a', 0, 'b', True)
        self.read = Call('next', 'b', 'GET', 0, 2)
        self.ack = Seen('first', 'b', 5)

    def event(self, q, at=10, seen=(), notice=None):
        return at, q, seen, notice, None, ()

    def start(self):
        self.obs.issue(self.event(self.open, 1))
        self.assertTrue(self.obs.finish('first', authorizations=(self.grant,)))

    def test_prior_only(self):
        self.start()
        self.assertIsNone(self.model.closures[0].status)
        answers = self.obs.issue(self.event(self.read, seen=(self.ack,)))
        self.assertEqual(answers, (2,1,2,1,3))
        self.assertEqual(len(self.model.closures), 1)
        self.obs.finish('next', ordinary=(Result('next','b',404,False), None, 50))
        self.assertEqual(answers, (2,1,2,1,3))

    def test_no_receipt(self):
        self.start()
        self.assertEqual(self.obs.issue(self.event(self.read)), (2,)*5)

    def test_missing_authority(self):
        self.obs.issue(self.event(self.open, 1))
        self.assertFalse(self.obs.finish('first', authorizations=()))
        self.assertTrue(self.obs.disabled)
        self.assertEqual(self.obs.issue(self.event(self.read)), (63,)*5)

    def test_unknown_remains_unknown(self):
        self.start()
        self.model.mask = 63
        self.assertEqual(self.obs.issue(self.event(self.read, seen=(self.ack,))), (63,)*5)

    def test_changed_service(self):
        self.start()
        q = self.read._replace(service=1)
        self.assertEqual(self.obs.issue(self.event(q, seen=(self.ack,))), (2,)*5)

    def test_reset(self):
        self.start()
        self.assertEqual(self.obs.issue(self.event(self.read, seen=(self.ack,), notice=(6,7))), (2,)*5)

    def test_conflicting_receipts(self):
        self.start()
        self.assertEqual(self.obs.issue(self.event(self.read, seen=(self.ack,self.ack))), (2,)*5)
        self.assertTrue(self.obs.disabled)

    def test_no_future_type(self):
        with self.assertRaises(ValueError):
            self.obs.issue(self.event(self.read._replace(kind=0)), subtype='H')

    def test_same_time(self):
        self.start()
        self.assertEqual(self.obs.issue(self.event(self.read, 1)), (2,)*5)

    def test_denial_is_not_an_http_code(self):
        self.obs.issue(self.event(self.open, 1))
        denied = self.grant._replace(after='a', granted=False)
        self.assertTrue(self.obs.finish('first', authorizations=(denied,)))
        self.assertIsNone(self.model.closures[0].status)
        self.assertEqual(self.obs.issue(self.event(self.read._replace(before='a'),
                         seen=(self.ack._replace(after='a'),))), (2,)*5)
