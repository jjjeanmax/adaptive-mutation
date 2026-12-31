import unittest
from itertools import product

from phase_joint_paths406 import ARMS, Kernel, Joint, m


class Toy:
    initial = frozenset({(0, 0, ())})

    @staticmethod
    def predict(states, col):
        mask = 0
        for _, _, prev in states:
            mask |= Toy.answer(prev)
        return mask, states

    @staticmethod
    def answer(prev):
        if not prev:
            return 1
        return 3 if prev == ('G', 200) else 4 if prev[1] == 200 else 8

    @staticmethod
    def normalize(col, status):
        return status if status in (200, None) else 401

    @staticmethod
    def advance(states, col, status):
        return frozenset((0, 0, (m.OPS[col], code)) for code in
                         ((200, 401) if status is None else (status,)))


EDGES = {('G', 'G'), ('D', 'C'), ('C', 'G')}


def exhaustive(events, op):
    # Rebuild assignments, complete codes and uncompressed histories
    # directly from the prefix. Never use kernel or its cost accumulator.
    paths = [([[], []], [None, None])]
    for t, value, code in events:
        new = []
        for lines, waiting in paths:
            if t == 'issue':
                for lane in (0, 1):
                    if waiting[lane] is None:
                        for actual in ((200, 401) if code is None else (code,)):
                            busy = waiting.copy()
                            busy[lane] = value, actual
                            new.append((lines, busy))
            elif waiting[value] is not None:
                item = waiting[value]
                if code is None or item[1] == code:
                    done, busy = lines.copy(), waiting.copy()
                    done[value] = done[value] + [item]
                    busy[value] = None
                    new.append((done, busy))
        paths = new
    candidates = []
    for lines, waiting in paths:
        for lane in (0, 1):
            if waiting[lane] is not None:
                continue
            cost = 0
            for k, line in enumerate(lines):
                ops = [x[0] for x in line]
                if waiting[k] is not None:
                    ops.append(waiting[k][0])
                if k == lane:
                    ops.append(op)
                cost += sum(edge not in EDGES for edge in zip(ops, ops[1:]))
            prev = lines[lane][-1] if lines[lane] else ()
            raw = Toy.answer(prev)
            refined = (1 if op == 'G' else 2) if raw == 3 else raw
            candidates.append((lane, cost, raw, refined))
    low = min(row[1] for row in candidates)
    result = []
    for k in (0, 1):
        pool = [row for row in candidates if row[0] == k]
        best = min((row[1] for row in pool), default=None)
        a = b = c = d = 0
        for _, price, raw, corrected in pool:
            a |= raw
            b |= corrected
            if price == best:
                c |= corrected
                d |= raw
        result.append((a, b, c, c | (b & 1), d, c if low == best else 0))
    return tuple(zip(*result))


class TestJoint(unittest.TestCase):
    def setUp(self):
        self.kernel = Kernel(Toy(), EDGES)

    def test_explicit_enumeration(self):
        for codes in product((200, 401, None), repeat=3):
            for lane in (0, 1):
                machine = Joint(self.kernel)
                history = []
                for t, (event, item, code) in enumerate((
                        ('issue', 'G', codes[0]), ('issue', 'D', codes[1]),
                        ('return', lane, None), ('return', 1-lane, None),
                        ('issue', 'C', codes[2]), ('return', lane, None),
                        ('issue', 'G', 200), ('issue', 'C', 401),
                        ('return', 1, 200), ('return', 0, 401),
                        ('issue', 'D', 200))):
                    if event == 'issue':
                        self.assertEqual(machine.issue_at(t, 'GET', item),
                                         exhaustive(history, item))
                        machine.observe(code)
                    else:
                        machine.returned(t, item, code)
                    history.append((event, item, code))

    def test_costly_assignment_can_be_required(self):
        for k in (0, 1):
            s = Joint(self.kernel)
            for i, op in enumerate('GD'):
                s.issue_at(2*i, 'GET', op)
                s.observe(200)
                s.returned(2*i+1, k ^ i, 200)
            result = dict(zip(ARMS, s.issue_at(4, 'GET', 'C')))
            self.assertEqual(result['joint'][k], 0)
            self.assertEqual(result['paths'][k], 2)
            s.observe(None)
            s.returned(5, k, 401)
            self.assertEqual(s.issue_at(6, 'GET', 'G')[2][k], 8)

    def test_missing_codes_and_no_lookahead(self):
        for code in (None, 200, 401):
            s = Joint(self.kernel)
            self.assertEqual(s.issue_at(0, 'GET', 'G'), ((1, 1),)*6)
            s.observe(code)
            s.returned(1, 0, None)
            self.assertEqual(s.issue_at(2, 'GET', 'D')[1][0],
                             {200: 2, 401: 8, None: 10}[code])

    def test_errors(self):
        s = Joint(self.kernel)
        self.assertRaises(ValueError, s.observe, None)
        self.assertRaises(ValueError, s.issue_at, 0, 'POST', 'G')
        self.assertRaises(ValueError, s.returned, 0, True, 200)
        s.issue_at(1, 'GET', 'G')
        self.assertRaises(ValueError, s.issue_at, 2, 'GET', 'G')
        self.assertRaises(ValueError, s.observe, False)
        s.observe(402)
        self.assertRaises(ValueError, s.returned, 1, 0, 402)
        self.assertRaises(ValueError, s.returned, 2, 0, 401)
        s = Joint(self.kernel, limit=1)
        s.issue_at(0, 'GET', 'G')
        self.assertRaises(ValueError, s.observe, 200)
        s = Joint(self.kernel)
        for t in (0, 1):
            s.issue_at(t, 'GET', 'D')
            s.observe(None)
        self.assertRaises(ValueError, s.issue_at, 2, 'GET', 'G')
