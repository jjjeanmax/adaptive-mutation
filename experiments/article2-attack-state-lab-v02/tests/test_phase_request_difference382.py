"""Independent finite checks for the passive two-history comparison."""
from itertools import product
import unittest

from phase_request_difference382 import Question, completed
from phase_request_exclusions import Calibration, Prefix, Stream
from test_phase_request_channel import build


class DifferenceTest(unittest.TestCase):
    def test_completion_symbols_and_invalid_inputs(self):
        codes = [completed(op, status) for op in "GDCOHJRX" for status in (401, 200)]
        self.assertEqual(codes, list(range(16)))
        self.assertEqual(completed("G", 599), 0)
        for value in (None, True, 99, 600):
            with self.assertRaises(ValueError):
                completed("G", value)
        for history in ((True,), (16,), (-1,), (0,) * 33):
            with self.assertRaises(ValueError):
                Question((history, ()), complete=True)
        q = Question(((0,), (1,)), complete=True)
        for answer in ((True,), (16,), (0, 0), (), [0]):
            with self.assertRaises(ValueError):
                q.decide((1, 2), answer, aligned=True)
        for masks in ((False, 1), (64, 2), (0, 1)):
            with self.assertRaises(ValueError):
                q.decide(masks, (0,), aligned=True)

    def test_only_verified_complete_aligned_histories_can_restrict(self):
        for histories, complete in [(((0,), ()), True), (((0,), (1,)), False)]:
            q = Question(histories, complete=complete)
            self.assertEqual(q.decide((4, 4), (), aligned=True), (63, None))
        q = Question(((0,), (1,)), complete=True)
        self.assertEqual(q.decide((1, 4), (0,), aligned=False), (63, None))
        for hist in ((), (3, 0, 1), (0,) * 32):
            same = Question((hist, hist), complete=True)
            self.assertEqual(same.offsets, ())
            self.assertEqual(same.decide((1, 4), (), aligned=True), (5, None))
            self.assertEqual(same.decide((4, 4), (), aligned=True), (4, None))

    def test_choices_and_counterexamples(self):
        histories = ((4, 0, 1, 0, 7, 7, 7), (5, 2, 3, 4, 7, 7, 7))
        q = Question(histories, complete=True)
        self.assertEqual(q.offsets, (4, 5, 6))
        self.assertEqual(q.decide((1, 6), (0, 3, 0), aligned=True), (1, 0))
        self.assertEqual(q.decide((1, 6), (4, 3, 2), aligned=True), (6, 1))
        # A wholly substituted source can pass, outside the single-error contract.
        self.assertEqual(q.decide((1, 6), (8, 8, 8), aligned=True), (63, None))
        tail = Question(histories, complete=True, control="tail")
        self.assertEqual(tail.offsets, (1, 2, 3))
        self.assertEqual(tail.decide((1, 6), (7, 7, 7), aligned=True), (7, None))
        last = Question(((0,), (1,)), complete=True, control="last")
        self.assertEqual(last.offsets, (1,))
        self.assertEqual(last.decide((1, 6), (0,), aligned=True, errors=0), (1, 0))
        self.assertEqual(last.decide((1, 6), (1,), aligned=True, errors=0), (6, 1))

    def test_all_short_histories_losses_and_single_substitutions(self):
        # Generate replies by altering the transmitted tuple directly.
        # The third symbol models corruption distinct from both binary sources.
        for left, right in product(tuple(product((0, 1), repeat=3)), repeat=2):
            for mode in (None, "tail"):
                q = Question((left, right), complete=True, control=mode)
                positions = [i for i in (2, 1, 0) if mode or left[i] != right[i]]
                self.assertEqual(q.offsets, tuple(3-i for i in positions))
                for lost in product((False, True), repeat=len(positions)):
                    possible = [set(), set()]
                    for lane, history in enumerate((left, right)):
                        sent = tuple(None if drop else history[i]
                                     for i, drop in zip(positions, lost, strict=True))
                        possible[lane].add(sent)
                        for k, symbol in enumerate(sent):
                            if symbol is not None:
                                for replacement in (0, 1, 2):
                                    possible[lane].add(sent[:k] + (replacement,) + sent[k+1:])
                    for answer in possible[0] | possible[1]:
                        expected = ((9, None) if answer in possible[0] & possible[1]
                                    else (1, 0) if answer in possible[0] else (8, 1))
                        self.assertEqual(q.decide((1, 8), answer, aligned=True), expected)

    def test_oldest_offset_and_one_erasure_with_a_substitution(self):
        histories = ((0,) * 32, (1, 1, 1) + (0,) * 29)
        q = Question(histories, complete=True)
        self.assertEqual(q.offsets, (30, 31, 32))
        self.assertEqual(q.decide((2, 4), (1, 0, 0), aligned=True), (2, 0))
        self.assertEqual(q.decide((2, 4), (1, 0, None), aligned=True), (6, None))
        self.assertEqual(q.decide((2, 4), (None,) * 3, aligned=True), (6, None))


class PreviewTest(unittest.TestCase):
    def test_adjacent_and_cursor_preview_never_commit(self):
        outputs = build()
        calibration = Calibration()
        first = Prefix().observe(0, "GET", "C", 1)
        for record in (0, 1):
            calibration.add("test", record, first, 1)
        table = calibration.freeze()
        for model in (outputs.source, outputs):
            with self.subTest(model=type(model).__name__):
                stream, baseline = Stream(model, table), Stream(model, table)
                self.assertEqual(stream.preview(0, "GET", "C"), 3)
                with self.assertRaises(ValueError):
                    stream.finish(200)
                for number, op, status in ((0, "C", 200), (1, "D", None),
                                           (3, "G", 403), (4, "D", 200)):
                    expected = baseline.issue(number, "GET", op)
                    for probe in ("G", "C", op):
                        stream.preview(number, "GET", probe)
                    self.assertEqual(stream.preview(number, "GET", op), expected)
                    self.assertEqual(stream.issue(number, "GET", op), expected)
                    with self.assertRaises(ValueError):
                        stream.preview(number + 1, "GET", op)
                    stream.finish(status)
                    baseline.finish(status)
                    if model is outputs:
                        self.assertEqual(stream._source.counts, baseline._source.counts)
                for args in ((4, "GET", "C"), (5, "GET", None), (5, "POST", "C")):
                    with self.assertRaises(ValueError):
                        stream.preview(*args)
                self.assertEqual(stream.issue(5, "GET", "C"), baseline.issue(5, "GET", "C"))
