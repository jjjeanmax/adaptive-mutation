import unittest

from phase_guarded_copy import GuardedCopy, combine
from phase_client_history_copy import Envelope, Note, Sender, Call, Result
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import COUNT
from phase_request_two_lines import SCALE, ALL


class TestGuardedCopy(unittest.TestCase):
    def setUp(self):
        tree = dict(phase=[[-1,0,SCALE,0,0,0,0]], owner=[[-1,SCALE,0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        self.model = GuardedCopy(CompletionModel(tree),{})
        self.call = Call('r1','a','GET',0,1)

    def test_all_subsets(self):
        for old in range(1,64):
            for new in range(1,64):
                self.assertEqual(combine(old,new,False),new)
                x = combine(old,new,True)
                self.assertEqual(new & x,new)
                if old & 1:
                    self.assertTrue(x & 1)
                if new & 1 or not old & 1:
                    self.assertEqual(x,new)
                else:
                    self.assertEqual(x,new | old)

    def test_invalid(self):
        for args in ((1,0,True), (0,1,True), (64,1,True), (1,1,1), (False,3,True)):
            with self.assertRaises(ValueError):
                combine(*args)

    def test_failure_is_sticky(self):
        self.model.begin(1,self.call)
        self.assertEqual(self.model.begin(2,self.call),ALL)
        self.assertTrue(self.model.broken)
        self.assertEqual(self.model.begin(3,self.call),ALL)

    def test_delayed_copy(self):
        sender = Sender('opening')
        batch = ()
        for t in (1,2,3):
            q = self.call._replace(token='r'+str(t))
            self.model.begin(t,q,batch)
            self.model.close(Result(q.token,'a',200,False))
            packet = sender.send(Note(q.token,'a','a',t,t,True))
            batch = (packet,) if t>1 else ()
        self.assertFalse(self.model.broken)
        self.assertEqual([r.recovered for r,_,_ in self.model._views],[0,1])

    def test_future(self):
        self.model.begin(1,self.call)
        self.model.close(Result('r1','a',200,False))
        x = Envelope(Note('r1','a','a',2,2,True),None)
        self.assertEqual(self.model.begin(2,self.call._replace(token='r2'),(x,)),ALL)
        self.assertTrue(self.model.broken)

    def test_wrong_close(self):
        self.model.begin(1,self.call)
        self.model.close(Result('wrong','a',200,False))
        self.assertTrue(self.model.broken)
