import unittest

from phase_request_ingress import Ingress, Call, Grant
from phase_request_arrival import Seen
from phase_request_intake_selected import Selected
from phase_request_continuation import Continuation


class Model:
    broken = False

    def continuation(self, at, q, receipts, **kwargs):
        return Continuation(*(2,)*5)

    def close(self, result, witness=None, **kwargs):
        return object() if witness else None


class Tests(unittest.TestCase):
    def setUp(self):
        self.obs = Selected(Ingress(Model()), {k:[63] for k in 'DCOHJRX'})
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
