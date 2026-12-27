import unittest

from phase_request_attempt_history import AttemptHistory, UNKNOWN, GAP, FORWARD
from phase_request_worker_history import Call, Result


class Model:
    def __init__(self):
        self.features = []

    def infer(self, history, method, service, kind):
        self.features.append(history)
        return (49, 1) if kind == FORWARD else (2, 1)


def call(token='a', method='GET', kind=0):
    return Call(token, 'k', method, 0, kind)


def row(q, joined=False, code=200):
    return q, Result(q.token, q.before, code, joined), None


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.model = Model()
        self.h = AttemptHistory(self.model)

    def test_unseen_attempt_never_defaults_to_routine(self):
        self.h.close(1, [row(call())])
        second = AttemptHistory(self.model)
        self.assertEqual(second.estimate(2, [call('b')], None), (UNKNOWN,))
        self.assertEqual(self.model.features, [])

    def test_expiry_and_restart(self):
        self.h.close(1, [row(call())])
        self.assertEqual(self.h.estimate(1+GAP, [call('b')], None), ((2,1),))
        self.assertEqual(self.h.estimate(2+GAP, [call('c')], None), (UNKNOWN,))
        self.h.close(2+GAP, [row(call('c'), code=503)])
        self.assertEqual(len(self.h.past), 1)
        self.assertEqual(self.h.past[0][1], 2)

    def test_simultaneous_queries_use_one_snapshot(self):
        self.h.close(10, [row(call())])
        queries = [call('b'), call('c', 'POST')]
        prior = self.h.past
        self.h.estimate(11, queries, None)
        self.assertEqual(self.model.features, [prior, prior])
        self.assertEqual(self.h.last, 10)
        self.h.close(12, [row(q) for q in queries])
        self.assertIsNone(self.h.run)

    def test_confirmed_transfer_is_local_to_one_attempt_and_single_call(self):
        q = call('x', 'POST', FORWARD)
        self.h.close(3, [row(q, joined=True)])
        next_q = call('y', 'POST', FORWARD)
        self.assertEqual(self.h.estimate(4, [next_q], None), ((16,1),))
        self.assertEqual(self.h.estimate(4, [next_q,call('z')], None)[0], (49,1))
        self.h.close(5, [row(next_q, joined=False)])
        self.assertEqual(self.h.estimate(6, [q], None), ((49,1),))

    def test_interruption(self):
        self.h.close(1, [row(call())])
        self.h.interrupt()
        self.assertTrue(self.h.interrupted)
        self.assertEqual(self.h.run[4], 0)
        self.h.close(3, [row(call('b','POST'))])
        self.assertFalse(self.h.interrupted)

    def test_empty_or_regressive(self):
        self.h.close(20,[row(call())])
        for at,qs in [(19,[call('b')]),(20,[call('c')]),(21,[])]:
            with self.assertRaises(ValueError):
                self.h.estimate(at,qs,None)
            with self.assertRaises(ValueError):
                self.h.close(at,[row(q) for q in qs])
