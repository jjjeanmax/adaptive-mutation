import random
from phase_request_batch import BatchHistory
import unittest

from phase_request_direct import DirectHistory, predict
from phase_request_handler_history import CATALOG, FORWARD
from phase_request_opening_line import Retained
from phase_request_worker_history import Call, Result, Seen, GAP
from phase_request_task_intake import UNKNOWN


class Model:
    def infer(self, past, verb, service, kind):
        if not past:
            return UNKNOWN
        return (49 if kind==FORWARD else 2 << (service%3), 1 << (past[-1][1]+1))


def initial(cls):
    t = cls(Model())
    calls = (Call('first','x','GET',1,CATALOG), Call('second','y','POST',0,FORWARD))
    t.select(10,calls,(),(0,1))
    t.reconcile(calls,(Result('first','a',200,False),Result('second','b',200,True)))
    return t


PROOF = (Seen('first','a',11),Seen('second','b',12))


class BatchTest(unittest.TestCase):
    def test_group_replay(self):
        randoms = random.Random(238)
        for reverse in (False, True):
            fast, base = initial(BatchHistory), initial(DirectHistory)
            kept = Retained()
            at = 14
            for i in range(500):
                at += randoms.choice((1, 10, 100, GAP, GAP+1))
                n = randoms.choice((1, 2, 2, 3, 5))
                actual, proof, results = [], [], []
                for j in range(n):
                    k = randoms.randrange(2)
                    verb = randoms.choice(('POST','GET'))
                    q = Call(f'{i}-{j}', 'ab'[k], verb, randoms.randrange(2),
                             FORWARD if verb=='POST' else CATALOG)
                    actual.append(q)
                    results.append(Result(q.token, q.before, randoms.choice((200,None,400)), True))
                    proof.append(randoms.choice((k, k, 1-k, None, False, -1)))
                shown = list(actual)
                if i%7==3 and n == 1:
                    shown[0] = actual[0]._replace(before='b' if actual[0].before=='a' else 'a')
                notice = (at-1, at-1) if i==41 else None
                args = (kept, at, tuple(shown), PROOF if i==0 else (), tuple(proof), notice, None)
                expected = predict(base, *args)
                stamps = []
                found, ready = fast.batch(*args, reverse, lambda: stamps.append(1) or 42)
                self.assertEqual(found, expected)
                measured = n>1 and notice is None
                self.assertEqual(ready, 42 if measured else None)
                self.assertEqual(len(stamps), int(measured))
                for machine in (base, fast):
                    machine.reconcile(tuple(actual), tuple(results))
                for name in ('past', 'live', 'series', 'interrupted', 'transfer', 'pending', 'last'):
                    self.assertEqual(getattr(fast, name), getattr(base, name))

    def test_first_prediction_uses_consumer_order(self):
        calls = (Call('p','a','GET',1,CATALOG), Call('q','b','POST',0,FORWARD))
        for reverse in (False, True):
            machine = initial(BatchHistory)
            events = []
            fn = machine._infer
            machine._infer = lambda q,*args: events.append(q.token) or fn(q,*args)
            machine.batch(Retained(),20,calls,PROOF,(0,1),None,None,reverse,
                          lambda: events.append('ready') or 10)
            self.assertEqual(events, ['q','ready','p'] if reverse else ['p','ready','q'])

    def test_whole_group_checked_before_first_position(self):
        q = Call('next','a','GET',1,CATALOG)
        for group, proof in (((q,q),()), ((q,q._replace(token='first')),PROOF),
                             ((q,q._replace(token='other',before='x')),()),
                             ((q,q._replace(token='other')),(Seen('first','a',20),))):
            tracker = initial(BatchHistory)
            with self.assertRaises(ValueError):
                tracker.batch(Retained(),20,group,proof,(0,1),None,None,False,
                              lambda: self.fail('premature'))
            self.assertTrue(tracker.broken)

    def test_incomplete_group(self):
        qs = (Call('p','new','GET',1,CATALOG), Call('q','b','POST',0,FORWARD))
        args = (Retained(),20,qs,PROOF,(0,1),None,None)
        pairs,_ = initial(BatchHistory).batch(*args,True,lambda: 11)
        self.assertEqual(pairs, predict(initial(DirectHistory), *args))

    def test_unknown_origin_and_inconsistent_receipt(self):
        qs = (Call('p','a','GET',1,CATALOG), Call('q','b','POST',0,FORWARD))
        for proof in (None, (), (0,), (0,0), (1,1), (False,-1), (None,None)):
            args = (Retained(),20,qs,PROOF,proof,None,None)
            pairs,_ = initial(BatchHistory).batch(*args,False,lambda: 11)
            self.assertEqual(pairs, predict(initial(DirectHistory), *args))
            if proof == (0,0):
                self.assertEqual(pairs[1],UNKNOWN)


if __name__ == '__main__':
    unittest.main()
