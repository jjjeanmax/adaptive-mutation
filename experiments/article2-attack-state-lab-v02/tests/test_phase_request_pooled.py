import itertools
import unittest

import phase_request_pooled as p


def answer(model, past, op="R"):
    stream = model.stream()
    for symbol, code in past:
        stream.issue(symbol)
        stream.finish(code)
    return stream.issue(op)


class PooledTests(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(p.fit([]).stream().issue("R"), p.ALL)

    def test_support(self):
        for n, result in [(11, p.ALL), (12, 4)]:
            self.assertEqual(answer(p.fit([[("R", 200, 2)]] * n), []), result)

    def test_start(self):
        data = [[("R", 200, 0), ("R", 200, 3)]] * 20
        self.assertEqual(answer(p.fit(data), []), 1)
        self.assertEqual(answer(p.fit(data, start=False), []), 9)
        self.assertEqual(answer(p.fit(data), [("R", 200)]), 8)

    def test_threshold_and_equal_counts(self):
        for n, expected in ((38, 1), (37, 13)):
            self.assertEqual(answer(p.fit([[("R", 200, 0)]] * n +
                [[("R", 200, i)] for i in (2, 3)]), []), expected)

    def test_no_current_status(self):
        data = [[("G", x, q), ("R", x, q)] for x, q in ((200, 0), (401, 5))] * 24
        model = p.fit(data)
        self.assertEqual(answer(model, [], "G"), 33)
        self.assertEqual(answer(model, [("G", 401)]), 32)
        self.assertEqual(answer(model, [("G", 409)]), 32)
        self.assertEqual(answer(model, [("G", 200)]), 1)
        self.assertEqual(answer(model, [("G", None)]), 33)

    def test_shorter_context(self):
        data = [[("C", 401, 1), ("R", 200, 5)]] * 100
        data += [[("C", 200, 0), ("R", 200, 0)]] * 3
        self.assertEqual(answer(p.fit(data), [("C", 200)]), 32)

    def test_missing_all_completions(self):
        codes = (200, 401)
        cases = list(itertools.product(codes, repeat=4))
        data = [[("C", c, 0) for c in seq] + [("R", 200, i % 6)]
                for i, seq in enumerate(cases)] * 12
        model = p.fit(data)
        for mask in itertools.product((None,) + codes, repeat=4):
            expected = 0
            for seq in cases:
                if all(x is None or x == c for x, c in zip(mask, seq)):
                    expected |= answer(model, [("C", c) for c in seq])
            self.assertEqual(answer(model, [("C", c) for c in mask]), expected)

    def test_loss_cap(self):
        data = [[("C", c, 0) for c in seq] + [("R", 200, 1)]
                for seq in itertools.product((200, 401), repeat=9)] * 12
        self.assertEqual(answer(p.fit(data), [("C", None)] * 9), p.ALL)

    def test_forget(self):
        copies = [("C", 200, 0)] * p.DEPTH
        data = [[("O", x, 0)] + copies + [("R", 200, q)]
                for x, q in ((200, 3), (401, 1))] * 12
        history = [("O", 200)] + [("C", 200)] * p.DEPTH
        self.assertEqual(answer(p.fit(data), history), 10)
        self.assertEqual(answer(p.fit(data, sticky=True), history), 8)

    def test_protocol(self):
        s = p.fit([]).stream()
        for op in (None, "XG", "", 0, "q1"):
            with self.assertRaises(ValueError):
                s.issue(op)
        with self.assertRaises(ValueError):
            s.finish(200)
        s.issue("G")
        with self.assertRaises(ValueError):
            s.issue("C")
        for code in (True, 200.0, 0, 600):
            with self.assertRaises(ValueError):
                s.finish(code)
        s.finish(None)

    def test_training_input(self):
        for event in (("G", 200, 6), ("G", 200, False), ("", 200, 0), ("R", None, 2)):
            with self.assertRaises(ValueError):
                p.fit([[event]])
