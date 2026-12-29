from pathlib import Path
import sys
import unittest

from phase_request_ingress import Call, Grant, Result
from phase_request_continuation import Continuation

OUT = Path(__file__).resolve().parents[3] / '.venv' / 'local325'
sys.path.insert(0, str(OUT))
try:
    from phase_request_inprocess import LocalIngress
except ModuleNotFoundError as e:
    if e.name != 'phase_request_inprocess':
        raise
    LocalIngress = None
finally:
    sys.path.pop(0)


def request(token='open', before='old', kind=3):
    return 40, Call(token, before, 'POST' if kind == 3 else 'GET', 1, kind), (), None, None, ()


class Recorder:
    broken = False

    def __init__(self):
        self.proofs = []
        self.proof = object()

    def continuation(self, at, q, receipts, **kwargs):
        self.proofs.append(kwargs['proof'])
        return Continuation(4, 4, 4, 4, 4)

    def close(self, result, witness=None, **kwargs):
        return self.proof if witness is True else None


@unittest.skipIf(LocalIngress is None, 'run build_phase_inprocess.py first')
class LocalTests(unittest.TestCase):
    def make(self, clock=range(3, 60)):
        return LocalIngress(Recorder(), 99, iter(clock).__next__)

    def test_receipt_precedes_authorization(self):
        obj = self.make()
        ticket = obj.begin(100, 1, 1)
        self.assertEqual(obj.register(ticket, request()), (3, 4, 5, 6, 4, 4, False))
        self.assertEqual(obj.model.proofs, [None])
        self.assertIsNone(obj.active)
        self.assertTrue(obj.finish('open', authorizations=(Grant('open','old',1,'new',True),)))
        obj.register(obj.begin(101, 2, 7), request('next','new',1))
        self.assertIs(obj.model.proofs[-1], obj.model.proof)
        self.assertTrue(obj.finish('next', ordinary=(Result('next','new',200,False),None,10)))
        self.assertEqual(obj.totals[4], 2)

    def test_lost_grant_blocks_unknown_binding(self):
        obj = self.make()
        obj.register(obj.begin(100, 1, 1), request())
        self.assertFalse(obj.finish('open', authorizations=()))
        msg = obj.register(obj.begin(101, 2, 7), request('next','new',1))
        self.assertEqual(msg[4:6], (63, 63))
        self.assertEqual(obj.model.proofs, [None])

    def test_foreign_ticket(self):
        obj = self.make()
        obj.begin(100, 1, 1)
        with self.assertRaises(ValueError):
            obj.register(self.make().begin(100, 1, 1), request())
        self.assertTrue(obj.broken)
        self.assertFalse(obj.model.proofs)

    def test_duplicate_token(self):
        obj = self.make()
        obj.register(obj.begin(100, 1, 1), request())
        obj.finish('open', authorizations=(Grant('open','old',1,'old',False),))
        with self.assertRaises(ValueError):
            obj.register(obj.begin(101, 2, 7), request())
        self.assertEqual(sum(obj.totals), 1)

    def test_bad_clock_stops_epoch(self):
        obj = self.make((3, 2))
        with self.assertRaises(ValueError):
            obj.register(obj.begin(100, 1, 1), request())
        self.assertTrue(obj.broken)
        self.assertFalse(sum(obj.totals))

    def test_exact_limit_is_expired(self):
        obj = self.make((3, 4, 250000001, 250000002))
        msg = obj.register(obj.begin(100, 1, 1), request())
        self.assertEqual(msg[4:6], (63, 4))
        self.assertEqual(obj.totals[63], 1)
