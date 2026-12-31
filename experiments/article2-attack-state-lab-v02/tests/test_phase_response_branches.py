import unittest
from types import SimpleNamespace as Record

from phase_request_channel import m
from phase_request_exclusions import Context
from phase_response_branches import ResponseBranches


def fixture():
    # 200 selects a different automaton output. 401 changes the adjacent
    # rule, 404 the latest exception, 409 the penultimate exception.
    width = len(m.OPS)
    model = Record(fast=((0, 0) + (0, 1)*width, (0, 0) + (0, 1)*width),
                   slow=((0, 0, 0),))
    rows = Record(exact=tuple(((base, 0, (base,)*6),)*width for base in (1, 2)),
                  methods=(((0, -1),)*width,),
                  additions={(1, 'G', 'G', 401, 1): 4,
                             (1, 'G', 'G', 400, 1): 32})
    corrections = Record(replicated={
        Context('G', 1, ('G', 404, 1), ('start',)): 8,
        Context('G', 5, ('G', 401, 1), ('G', 409, 1)): 16,
        Context('G', 33, ('G', 400, 5), ('G', 401, 1)): 16})
    return ResponseBranches(Record(source=model, rows=rows), corrections)


def run_line(model, statuses):
    s = model.stream()
    for i, status in enumerate(statuses):
        s.issue(i, 'GET', 'G')
        s.finish(status)
    return s.issue(len(statuses), 'GET', 'G')


class TestResponseBranches(unittest.TestCase):
    def test_exact_classes(self):
        model = fixture()
        for code, expected in ((200, 2), (400, 33), (401, 5), (404, 9), (408, 1)):
            self.assertEqual(run_line(model, [code]), expected)
        self.assertEqual(run_line(model, [409, 401]), 21)
        self.assertEqual(run_line(model, [401, 400]), 49)
        self.assertEqual(run_line(model, [404, 401]), 5)

    def test_union(self):
        model = fixture()
        for suffix in ([], [401], [400, 401], [200, 200]):
            expected = 0
            for code in range(100, 600):
                expected |= run_line(model, [code] + suffix)
            self.assertEqual(run_line(model, [None] + suffix), expected)
        # 404 contributes only at the first response. The 409 rule
        # applies at the second, and only on a compatible branch.
        self.assertEqual(run_line(model, [None, None]), 55)

    def test_order_and_isolation(self):
        model = fixture()
        s = model.stream()
        for bad in ((1, 'GET', 'G'), (False, 'GET', 'G'),
                    (0, 'POST', 'G'), (0, 'GET', None)):
            self.assertRaises(ValueError, s.issue, *bad)
        self.assertRaises(ValueError, s.finish, None)
        self.assertEqual(s.issue(0, 'GET', 'G'), 1)
        self.assertRaises(ValueError, s.issue, 1, 'GET', 'G')
        for bad in (0, 600, 200.0, False):
            self.assertRaises(ValueError, s.finish, bad)
        s.finish(None)
        self.assertEqual(s.width, 6)
        self.assertEqual(model.stream().width, 1)
        self.assertEqual(s.issue(1, 'GET', 'G'), 47)
        s.finish(200)
        s.issue(2, 'GET', 'G')
        s.finish(200)
        self.assertEqual(s.width, 4)
        s.issue(3, 'GET', 'G')
        s.finish(200)
        self.assertEqual(s.width, 1)
