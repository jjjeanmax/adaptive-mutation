import unittest

from phase_request_access_route import AccessRoute, ACCESS, RETRY, BOTH, REPEAT, Call, Result, Seen
from phase_request_handler_history import CATALOG, OPEN, FORWARD, READ_REMOTE
from phase_request_two_lines import GAP


class Stream:
    def __init__(self):
        self.model = AccessRoute()
        self.token = 0
        self.t = 0
        self.receipts = ()
        self.name = 'a'

    def act(self, op, *, mask=25, service=0, status=200, delta=20,
            changed=False, joined=None, rotate=None, confirm=True, auth=True):
        self.token += 1
        self.t += delta
        tok = str(self.token)
        kind = dict(O=OPEN,C=CATALOG,H=FORWARD,J=FORWARD,R=READ_REMOTE,U=0)[op]
        call = Call(tok,self.name,'POST' if op in 'OHJ' else 'GET',service,kind)
        out = self.model.issue(mask,self.t,call,self.receipts,changed=changed,subtype=op)
        if rotate if rotate is not None else op=='O' and status==200:
            self.name = 'new'+tok
        result = Result(tok,self.name,status,op in 'JR' if joined is None else joined)
        verify = op=='O' and auth
        self.model.close(result,status==200 if verify else None,verified=verify)
        self.receipts = (Seen(tok,self.name,self.t+1),) if confirm else ()
        return out

    def prefix(self, seq='OHJ'):
        for op in seq:
            self.act(op)
        return self


class AccessRouteTests(unittest.TestCase):
    def test_extra_evidence_requires_a_later_event(self):
        s = Stream().prefix('OH')
        self.assertEqual(s.act('J').routed,25)
        self.assertEqual(s.act('C',mask=8),(8,9,1,1,ACCESS|BOTH))
        for _ in range(8):
            self.assertEqual(s.act('C').evidence,ACCESS|BOTH|REPEAT)
        self.assertFalse(s.model.stopped)

    def test_only_directly_adjacent_confirmed_route(self):
        for seq in ('OJ','OH','HJ','OHCJ','OR','OUHJ','OHH'):
            self.assertEqual(Stream().prefix(seq).act('C').routed,25)
        for kwargs in (dict(confirm=False),dict(status=401),dict(joined=False),dict(status=None)):
            s = Stream().prefix('OH')
            s.act('J',**kwargs)
            self.assertEqual(s.act('C').evidence,0)

    def test_direct_retry_and_a_second_read(self):
        s = Stream()
        s.act('O',status=401)
        s.act('O')
        self.assertEqual(s.act('C').split,25)
        self.assertEqual(s.act('C'),(25,25,25,8,ACCESS|RETRY|REPEAT))
        self.assertEqual(s.act('C',mask=1).split,1)
        self.assertEqual(Stream().prefix('OCC').act('C').split,25)

    def test_retry_needs_verified_failure(self):
        for kwargs in (dict(auth=False),dict(confirm=False),dict(service=1),dict(rotate=True)):
            s = Stream()
            s.act('O',status=401,**kwargs)
            self.assertEqual(s.prefix('OC').act('C').split,25)

    def test_breaks_and_boundary(self):
        for kwargs in (dict(delta=GAP+1),dict(service=1),dict(changed=True)):
            self.assertEqual(Stream().prefix().act('C',**kwargs).evidence,0)
        self.assertEqual(Stream().prefix().act('C',delta=GAP).routed,1)
        self.assertEqual(Stream().prefix('OHJO').act('C').evidence,ACCESS)

    def test_independent_lanes(self):
        s = Stream().prefix('OH')
        original = s.name
        s.name = 'b'
        s.prefix('OJ')
        other = s.name
        s.name = original
        s.act('J')
        s.name = other
        self.assertEqual(s.act('C').routed,25)
        s.name = original
        self.assertEqual(s.act('C').routed,1)
        self.assertFalse(s.model.stopped)

    def test_invalid_or_tied_delivery(self):
        s = Stream().prefix()
        s.receipts *= 2
        self.assertEqual(s.act('C').routed,25)
        self.assertTrue(s.model.stopped)
        s = Stream().prefix()
        self.assertEqual(s.act('C',delta=1).routed,25)
        self.assertTrue(s.model.stopped)
        s = Stream().prefix()
        s.receipts = ()
        self.assertEqual(s.act('C',delta=0).routed,25)
        self.assertEqual(s.act('C').routed,25)

    def test_unknown_and_mismatched_results(self):
        s = Stream().prefix()
        self.assertEqual(s.act('U').routed,25)
        self.assertEqual(s.act('C').evidence,0)
        s.model.close(Result('x','q',200,False))
        self.assertTrue(s.model.stopped)
        with self.assertRaises(ValueError):
            s.act('C',mask=0)
