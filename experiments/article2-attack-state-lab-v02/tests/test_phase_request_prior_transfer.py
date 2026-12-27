import unittest

from phase_request_prior_transfer import PriorTransfer, Transfer, CROSS, AMBIGUOUS, GAP
from phase_request_queue_counts import Admission
from phase_request_task_sources import Task, Observation


A, B = JOBS = Task('s', 'a', 1), Task('s', 'b', 1)


class Fixed:
    def infer(self, *args):
        return 16, 63


def post(r, job=A):
    return Observation(r, 'POST', 0, 4, job, job)


def register(o, tick, *queries, sizes=None):
    if sizes is None:
        sizes = tuple(sum(q.claim == job for q in queries) for job in JOBS)
    sample = Admission(JOBS, frozenset(q.request for q in queries), sizes, 1)
    return o.issue_at(tick, queries, None, sample, sent=0, decision=2)


def seed():
    o = PriorTransfer(Fixed(), JOBS)
    for i in range(4):
        register(o, i*10, post(str(i))._replace(method='GET', kind=2))
        assert o.close(((str(i), 200, None),))
    return o


def begin(witnesses=(Transfer('prior', A, 40),), status=200, obs=None):
    o = seed()
    register(o, 40, obs or post('prior'), sizes=(1, 0))
    assert o.close((('prior', status, None),), witnesses)
    return o


class PriorTransferTests(unittest.TestCase):
    def test_strict_scope(self):
        for item in (Transfer('prior', A, 41), Transfer('prior', A, 39),
                     Transfer('other', A, 40), Transfer('prior', B, 40),
                     Transfer('prior', Task('s', 'a', 2), 40),
                     Transfer('prior', Task('other', 'a', 1), 40), None):
            with self.subTest(witness=item):
                self.assertEqual(register(begin((item,)), 70, post('current')),
                                 ((AMBIGUOUS, 63),))

    def test_positive_and_expiry(self):
        self.assertEqual(register(begin(), 70, post('current')), ((CROSS, 63),))
        self.assertEqual(register(begin(), 40+GAP, post('current')), ((CROSS, 63),))
        a = register(begin(), 41+GAP, post('current'))
        b = register(begin(()), 41+GAP, post('current'))
        self.assertEqual(a, b)

    def test_missing_status_and_duplicate(self):
        t = Transfer('prior', A, 40)
        for obj in (begin(()), begin((t,t)), begin(status=None), begin(status=404),
                    begin(obs=post('prior')._replace(kind=0)),
                    begin(obs=post('prior')._replace(endpoint=B))):
            self.assertEqual(register(obj, 70, post('current')), ((AMBIGUOUS, 63),))

    def test_current_disagreement_or_missing_type(self):
        for q in (post('cur')._replace(endpoint=B), post('cur')._replace(kind=0)):
            self.assertEqual(register(begin(), 70, q), ((AMBIGUOUS, 63),))

    def test_previous_only(self):
        o = begin()
        self.assertEqual(register(o, 42, post('middle')), ((16, 63),))
        self.assertTrue(o.close((('middle', 200, None),)))
        before = register(o, 80, post('next'))
        self.assertTrue(o.close((('next', 200, None),), (Transfer('next', A, 80),)))
        self.assertEqual(before, ((AMBIGUOUS, 63),))

    def test_concurrent(self):
        o = begin()
        register(o, 50, post('sibling', B))
        self.assertTrue(o.close((('sibling', 200, None),)))
        a, b = register(o, 70, post('cur'), post('other', B))
        self.assertEqual(a, (CROSS, 63))
        baseline = begin(())
        register(baseline, 50, post('sibling', B))
        self.assertTrue(baseline.close((('sibling', 200, None),)))
        old = register(baseline, 70, post('cur'), post('other', B))
        self.assertEqual(old[0], (AMBIGUOUS, 63))
        self.assertEqual(b, old[1])
        self.assertEqual(register(begin(), 70, post('one'), post('two')),
                         ((AMBIGUOUS, 63),)*2)

    def test_abort(self):
        o = begin()
        register(o, 42, post('middle'))
        self.assertFalse(o.close((('wrong', 200, None),), (Transfer('middle', A, 42),)))
        self.assertEqual(o.previous, [None, None])
        self.assertEqual(register(o, 70, post('current')), ((63, 63),))
