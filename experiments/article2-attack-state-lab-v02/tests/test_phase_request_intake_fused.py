from pathlib import Path
import sys
import unittest

from phase_request_ingress import Ingress, Call, Grant
from phase_request_arrival import Seen
from phase_request_continuation import Continuation

OUT = Path(__file__).resolve().parents[3] / '.venv' / 'local327'
sys.path.insert(0, str(OUT))
try:
    from phase_request_intake_fused import Fused
except ModuleNotFoundError as e:
    if e.name != 'phase_request_intake_fused':
        raise
    Fused = None
finally:
    sys.path.pop(0)


class Model:
    broken = False

    def continuation(self, at, q, receipts, **kwargs):
        return Continuation(*(2,)*5)

    def close(self, result, witness=None, **kwargs):
        return object() if witness else None


@unittest.skipIf(Fused is None, "optional extension not built")
class Tests(unittest.TestCase):
    def setUp(self):
        self.obs = Fused(Ingress(Model()), {k:[63] for k in 'DCOHJRX'})
        self.open = 1,Call('open','a','POST',0,3),(),None,None,()
        self.next = 5,Call('read','b','GET',0,2),(Seen('open','b',3),),None,None,()

    def test_selected(self):
        self.assertEqual(self.obs.issue(self.open),2)
        self.obs.finish('open',authorizations=(Grant('open','a',0,'b',True),))
        self.assertEqual(self.obs.issue(self.next),1)

    def test_bad_grant(self):
        self.obs.issue(self.open)
        self.assertFalse(self.obs.finish('open',authorizations=(Grant('x','a',0,'b',True),)))
        self.assertTrue(self.obs.disabled)
        self.assertEqual(self.obs.issue(self.next),63)

    def test_unknown_type(self):
        with self.assertRaises(ValueError):
            self.obs.issue(self.next,subtype='H')

    def test_foreign_job(self):
        sink = type('Sink', (), {'active':object()})()
        with self.assertRaises(ValueError):
            self.obs.register(sink,object(),self.open)
        self.assertIsNone(self.obs.ingress.pending)

    def test_receipt_is_not_prior(self):
        self.obs.issue(self.open)
        self.obs.finish('open', authorizations=(Grant('open','a',0,'b',True),))
        event = (*self.next[:2],(Seen('open','b',5),),*self.next[3:])
        self.assertEqual(self.obs.issue(event), 2)
        self.assertTrue(self.obs.disabled)

    def test_refusal_does_not_confirm_opening(self):
        self.obs.issue(self.open)
        self.obs.finish('open', authorizations=(Grant('open','a',0,'a',False),))
        event = (5,Call('read','a','GET',0,2),(Seen('open','a',3),),None,None,())
        self.assertEqual(self.obs.issue(event), 2)

    def test_reject_invalid_support(self):
        for v in [True,0,64,-1]:
            with self.assertRaises(ValueError):
                Fused(Ingress(Model()), {k:[v] for k in 'DCOHJRX'})

    def test_no_receipt_means_no_refinement(self):
        self.obs.issue(self.open)
        self.obs.finish('open', authorizations=(Grant('open','a',0,'b',True),))
        self.assertEqual(self.obs.issue((*self.next[:2],(),*self.next[3:])), 2)
