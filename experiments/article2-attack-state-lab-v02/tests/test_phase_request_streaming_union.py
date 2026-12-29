import unittest

from phase_request_completion_set import CompletionModel
from phase_request_handler_history import CATALOG, COUNT, OPEN
from phase_request_opening_ledger import Authorization, Receipt
from phase_request_streaming_union import Call, Decision, Note, Result, StreamingUnion
from phase_request_two_lines import ALL, SCALE


class StreamingTests(unittest.TestCase):
    def setUp(self):
        tree = dict(phase=[[-1,0,0,0,0,SCALE,0]], owner=[[-1,SCALE,0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        self.model = StreamingUnion((CompletionModel(tree),{}), {k:[ALL] for k in 'DCOHJRX'})
        self.q = Call('read','b','GET',0,CATALOG)

    def opener(self, at=1, until=12):
        m = self.model
        m.issue(at,'s',Call('prev','a','POST',0,OPEN))
        m.close(Result('prev','a',401,False),False,0,True)
        m.register(Note('prev','a','a',at+1,at+1,False))
        m.register(Authorization('exchange','a','b','s',10,True))
        m.register(Receipt('prev','a','a',at+1,11,False))
        m.register(Receipt('exchange','a','b',12,until,True))

    def test_union(self):
        for x in range(1,64):
            for y in range(1,64):
                out = Decision(x,y).possible
                self.assertEqual(out,x|y)
                self.assertEqual(out.bit_count()==1,x==y and x.bit_count()==1)

    def test_link(self):
        self.opener()
        out = self.model.issue(13,'s',self.q)
        self.assertIn(out.possible,range(1,64))
        self.assertEqual(out.strict,out.tied)
        for _,active in self.model.branches:
            self.assertEqual(set(active),{'b'})
        self.model.close(Result('read','b',200,False),None,10,False)

    def test_tied_prior(self):
        self.opener(10)
        before = [a['a'] for _,a in self.model.branches]
        self.model.issue(13,'s',self.q)
        after = [a['b'] for _,a in self.model.branches]
        self.assertIsNot(before[0],after[0])
        self.assertIs(before[1],after[1])

    def test_equal_delivery(self):
        self.opener(1,13)
        self.model.issue(13,'s',self.q)
        for _,active in self.model.branches:
            self.assertEqual(set(active),{'a','b'})

    def test_incomplete(self):
        self.model.issue(13,'s',self.q)
        with self.assertRaises(ValueError):
            self.model.issue(14,'s',self.q)
        with self.assertRaises(ValueError):
            self.model.close(Result('other','b',200,False),None,10,False)
        self.assertTrue(self.model.stopped)

    def test_unknown_direct_token(self):
        with self.assertRaises(ValueError):
            self.model.register(Note('prev','a','a',1,1,True))
        self.assertTrue(self.model.stopped)
