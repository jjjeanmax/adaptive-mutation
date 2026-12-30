import unittest

from phase_request_adjacent_errors import Errors, Stream
from phase_request_anonymous import Anonymous, Forecast


class Source:
    history = ()
    last = -1

    def issue(self, i, method, op):
        value = 32 if i != self.last + 1 else 1 << (len(self.history) % 5)
        self.last = i
        self.op = op
        return value

    def finish(self, status, *, confirmed=None):
        self.history += ((self.op, status),)


class Model:
    def stream(self):
        return Stream(Source(), Errors().freeze())


def call(s, op='G', status=200):
    a = s.issue('POST' if op == 'O' else 'GET', op)
    s.observe(status)
    return a


class AnonymousTest(unittest.TestCase):
    def test_prefix_and_label_symmetry(self):
        for lane in (0, 1):
            s = Anonymous(Model())
            self.assertEqual(call(s).masks, (1, 1))
            s.returned(lane, 200)
            a = call(s)
            self.assertEqual(a.union(), 3)
            self.assertEqual(a.conditional(lane, 1), 2)
            self.assertEqual(a.conditional(1-lane), 1)
            self.assertEqual(a.conditional(lane, 0), 3)
            self.assertEqual(s.base[lane]._stream.history, (('G', 200),))

    def test_mixed_verb_preserves_gap(self):
        s = Anonymous(Model())
        call(s)
        call(s, 'O')
        s.returned(0, 200)
        s.returned(1, 200)
        self.assertEqual(s.gaps, 2)
        self.assertEqual(call(s).masks, (32, 32))

    def test_shared_method_and_exact_agreement(self):
        for second in ('C', 'G'):
            s = Anonymous(Model())
            call(s)
            call(s, second)
            s.returned(1, 200)
            s.returned(0, 200)
            for x in s.base:
                self.assertEqual(x._stream.history, ((None if second == 'C' else 'G', 200),))
            self.assertEqual(s.uncertain, 2)
            self.assertEqual(s.common, 2 if second == 'G' else 0)

    def test_return_cannot_rewrite_prior_forecast(self):
        s = Anonymous(Model())
        a = call(s, 'C', 409)
        b = call(s)
        s.returned(0, 200)
        c = call(s, 'D')
        self.assertEqual(c.masks, (2, 0))
        self.assertRaises(ValueError, c.conditional, 1)
        s.returned(1, 409)
        s.returned(0, 200)
        self.assertEqual(a.masks, b.masks)
        self.assertEqual(a.counts, (0, 0))
        self.assertEqual(s.base[0]._stream.history, (('G', 200), ('D', 200)))
        self.assertEqual(s.base[1]._stream.history, (('C', 409),))

    def test_drop_does_not_change_physical_counts(self):
        s = Anonymous(Model(), drop=True)
        call(s)
        call(s)
        s.returned(1, 200)
        s.returned(0, 200)
        self.assertEqual(call(s), Forecast((1, 1), (1, 1)))

    def test_counter_collision(self):
        a = Forecast((1, 4), (7, 11))
        self.assertEqual(a.conditional(0, 2), 5)
        self.assertEqual(a.conditional(0, 4), 1)
        self.assertEqual(a.conditional(1, 4), 4)
        self.assertRaises(ValueError, a.conditional, 0, -1)

    def test_invalid_or_unobserved(self):
        s = Anonymous(Model(), 1)
        self.assertRaises(ValueError, s.observe, 200)
        self.assertRaises(ValueError, s.issue, 'GET', None)
        self.assertRaises(ValueError, s.issue, 'GET', 'O')
        s.issue('GET', 'D')
        self.assertRaises(ValueError, s.returned, 0, 200)
        s.observe(200)
        self.assertRaises(ValueError, s.issue, 'GET', 'G')
        self.assertRaises(ValueError, s.returned, 0, 409)
        self.assertRaises(ValueError, s.returned, 1, 200)
        self.assertRaises(ValueError, Anonymous(Model(), limit=1).issue, 'GET', 'G')
