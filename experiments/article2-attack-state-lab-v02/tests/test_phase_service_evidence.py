from unittest import TestCase
from phase_service_evidence import (CompletionWindow, GAP, variants, projected, evidence,
                                    FORWARD, READ_REMOTE, WIDTH, COUNT)
from phase_request_handler_history import signature
from phase_request_two_lines import SCALE


class Fixed:
    def evidence(self,pairs,kind):
        if kind==FORWARD:
            return 16, SCALE
        return 32,SCALE


class ServiceEvidenceTests(TestCase):
    def pair(self):
        w = CompletionWindow()
        w.register(1,'GET')
        w.notice(2,'GET')
        w.notice(3,None)
        return w

    def test_strict_order(self):
        self.assertEqual(self.pair().register(4,'GET'),(READ_REMOTE,READ_REMOTE,'GET'))
        self.assertEqual(self.pair().register(4,'POST')[:2],(0,0))
        self.assertEqual(self.pair().register(3,'GET')[0],0)

    def test_lookback(self):
        self.assertEqual(self.pair().register(GAP+1,'GET')[0],READ_REMOTE)
        self.assertEqual(self.pair().register(GAP+2,'GET')[0],0)

    def test_single(self):
        w = CompletionWindow()
        w.register(0,'GET')
        w.notice(2,'POST')
        self.assertEqual(w.register(4,'POST'),(0,FORWARD,None))

    def test_initial(self):
        w = CompletionWindow()
        w.notice(2,'GET')
        w.notice(3,None)
        self.assertEqual(w.register(4,'GET'),(0,0,None))

    def test_two_calls(self):
        for d in (None,'GET','POST','bad'):
            w = self.pair()
            w.notice(4,d)
            self.assertEqual(w.register(5,'GET'),(0,0,None))

    def test_reordered(self):
        w = self.pair()
        with self.assertRaises(ValueError):
            w.notice(0,None)
        self.assertEqual(w.register(4,'GET'),(0,0,None))

    def test_tied_anchors(self):
        w = CompletionWindow()
        w.register(1,'GET')
        w.register(1,'POST')
        w.notice(2,'GET')
        w.notice(3,None)
        self.assertEqual(w.register(4,'GET'),(0,0,None))

    def test_no_reuse(self):
        w = self.pair()
        w.register(4,'GET')
        self.assertEqual(w.register(5,'GET'),(0,0,None))

    def test_partial(self):
        w = CompletionWindow()
        w.register(0,'GET')
        w.notice(1,None)
        w.notice(2,'GET')
        self.assertEqual(w.register(4,'GET'),(0,0,None))

    def test_tied_events(self):
        w = CompletionWindow()
        w.register(0,'GET')
        w.notice(1,'GET')
        w.notice(1,None)
        self.assertEqual(w.register(2,'GET'),(0,0,None))

    def test_flags(self):
        x = signature(((0,1,COUNT+2),),'GET',1,0)
        self.assertEqual(projected(x,READ_REMOTE),signature(((0,1,COUNT+2),),'GET',1,READ_REMOTE))
        self.assertEqual(len(projected(x,FORWARD)),WIDTH)
        self.assertIsNone(projected(None,READ_REMOTE))
        with self.assertRaises(ValueError):
            projected(signature((),'GET',1,1),FORWARD)

    def test_missing_and_known(self):
        options = {(signature((),'GET',1,0),None)}
        self.assertEqual(variants(Fixed(),options,0,(5,0,5),63),(32,63,32,33))
        self.assertEqual(variants(Fixed(),options,0,(5,0,0),16),(32,16,16,32))
        self.assertEqual(variants(Fixed(),options,0,(0,0,0),16),(16,)*4)
        self.assertEqual(variants(Fixed(),options,5,(5,0,5),1),(1,)*4)

    def test_wrong_kind(self):
        self.assertEqual(evidence('HEAD','HEAD'),0)
        with self.assertRaises(ValueError):
            variants(Fixed(),set(),0,(1,0,0),63)
