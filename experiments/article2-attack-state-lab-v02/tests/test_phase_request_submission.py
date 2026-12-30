import unittest

import phase_request_submission as b
from phase_request_partial_index import Indexed
from phase_request_marginal import Marginal


class FirstSubmission(unittest.TestCase):
    def setUp(self):
        self.rows = [b.Fact(b'x', b'A', b.CREATE, 1, 1),
                     b.Fact(b'x', b'B', b.BACKUP, 2, 2),
                     b.Fact(b'x', b'A', b.RETURNED, 3, 5)]

    def match(self, rows, at=6, **flags):
        return b.available(rows, b'x', at, complete=True, one_shot=True, **flags).unique()

    def test_receipt_not_issue(self):
        self.assertIsNone(self.match(self.rows, 5, return_after_send=True))
        self.assertEqual(self.match(self.rows, return_after_send=True), b'B')
        self.assertIsNone(self.match(self.rows))

    def test_closed(self):
        self.rows[-1] = self.rows[-1]._replace(kind=b.CLOSED)
        self.assertIsNone(self.match(self.rows, return_after_send=True))
        self.assertEqual(self.match(self.rows, terminal=True), b'B')

    def test_incomplete(self):
        self.assertIsNone(b.available(self.rows[:1], b'x', 6, complete=True).unique())
        self.assertIsNone(b.available(self.rows[:1], b'x', 6, one_shot=True).unique())
        self.assertIsNone(self.match(self.rows[1:], return_after_send=True))
        self.assertIsNone(self.match([]))

    def test_inconsistent(self):
        for part in (dict(scope=b'y'), dict(version=b''), dict(occurred=9),
                     dict(kind=True),dict(received=-1)):
            self.assertIsNone(self.match(self.rows[:2]+[self.rows[2]._replace(**part)],
                                         return_after_send=True))

    def test_loss_and_reentry(self):
        samples = [[(j, 200 if i%2 else 401, (i+q)%6)
                    for i,j in enumerate('GOCXDOHRC'*6)] for q in range(3)]
        data = (samples * 15, [samples[0]]*20)
        left, ref = Indexed(*data), Marginal(*data)
        for trail in samples:
            a, b0 = left.stream(), ref.stream()
            for i, (op, st, _) in enumerate(trail*2):
                call = ('GET' if op in 'GDCRX' else 'POST', None if i%13 < 4 else op)
                self.assertEqual(a.issue(*call), b0.issue(*call))
                a.finish(None if i%7 == 1 else st)
                b0.finish(None if i%7 == 1 else st)

    def test_rare_phase_must_not_be_pruned(self):
        first = [[('O',200,0), ('C',200,1)]]*300 + [[('R',200,3), ('C',200,2)]]*12
        model = Indexed(first, [])
        row = model.stream()
        row.issue('GET', 'R')
        row.finish(None)
        self.assertEqual(row.issue('GET','C'), 4)
