import unittest
from concurrent.futures import ThreadPoolExecutor
from itertools import permutations
from threading import Barrier

from phase_quiescence422 import Quiescence


class TestQuiescence(unittest.TestCase):
    def setUp(self):
        self.q = Quiescence()

    def test_synchronous_return_separate_from_last_call(self):
        self.assertIs(self.q.idle(1, 1), False)
        self.assertIsNone(self.q.begin(1, 1, contained=True))
        self.assertIsNone(self.q.submit(1, 1, 0))
        self.assertIsNone(self.q.done(1, 1, 0))
        self.assertFalse(self.q.idle(1, 1))
        self.assertIsNone(self.q.seal(1, 1, admission_closed=True))
        self.assertIs(self.q.idle(1, 1), True)
        self.q.begin(1, 2, contained=True)
        self.assertFalse(self.q.idle(1, 1))
        self.assertFalse(self.q.idle(1, 2))
        self.q.seal(1, 2, admission_closed=True)
        self.assertFalse(self.q.idle(1, 1))
        self.assertTrue(self.q.idle(1, 2))

    def test_every_order_of_completion_and_seal(self):
        for lane, order in enumerate(permutations((0, 1, 2, 'seal')), 1):
            self.q.begin(lane, 1, contained=True)
            for rank in range(3):
                self.q.submit(lane, 1, rank)
            for event in order:
                self.assertFalse(self.q.idle(lane, 1), order)
                if event == 'seal':
                    self.q.seal(lane, 1, admission_closed=True)
                else:
                    self.q.done(lane, 1, event)
            self.assertTrue(self.q.idle(lane, 1), order)

    def test_concurrent_handlers_and_unrelated_lane(self):
        self.q.begin(1, 1, contained=True)
        for rank in range(9):
            self.q.submit(1, 1, rank)
        self.q.seal(1, 1, admission_closed=True)
        self.q.begin(2, 1, contained=True)
        self.q.submit(2, 1, 0)
        self.q.seal(2, 1, admission_closed=True)
        barrier = Barrier(8, timeout=10)

        def finish(rank):
            barrier.wait()
            self.q.done(1, 1, rank)
            return self.q.idle(1, 1)

        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(list(pool.map(finish, range(1, 9))), [False] * 8)
        self.q.done(2, 1, 0)
        self.assertTrue(self.q.idle(2, 1))
        self.assertFalse(self.q.idle(1, 1))
        self.q.done(1, 1, 0)
        self.assertTrue(self.q.idle(1, 1))

    def test_late_completion_and_reused_rank_do_not_cancel_each_other(self):
        for first, last in ((1, 2), (2, 1)):
            lane = first
            for generation in (1, 2):
                self.q.begin(lane, generation, contained=True)
                self.q.submit(lane, generation, 0)
                self.q.seal(lane, generation, admission_closed=True)
            self.q.done(lane, first, 0)
            self.assertFalse(self.q.idle(lane, 1))
            self.assertFalse(self.q.idle(lane, 2))
            self.q.done(lane, last, 0)
            self.assertFalse(self.q.idle(lane, 1))
            self.assertTrue(self.q.idle(lane, 2))

    def test_lost_completion_survives_multiple_new_generations(self):
        for generation in range(1, 11):
            self.q.begin(1, generation, contained=True)
            self.q.submit(1, generation, 0)
            if generation != 1:
                self.q.done(1, generation, 0)
            self.q.seal(1, generation, admission_closed=True)
            self.assertFalse(self.q.idle(1, generation))

    def test_hidden_delegate_or_still_open_queue_blocks_later_positive_result(self):
        for lane, (contained, closed) in enumerate(((False, True), (True, False)), 1):
            self.q.begin(lane, 1, contained=contained)
            self.q.submit(lane, 1, 0)
            self.q.done(lane, 1, 0)
            self.q.seal(lane, 1, admission_closed=closed)
            self.assertFalse(self.q.idle(lane, 1))
            self.q.begin(lane, 2, contained=True)
            self.q.seal(lane, 2, admission_closed=True)
            self.assertFalse(self.q.idle(lane, 2))

    def test_bad_stream_cannot_regain_coverage_by_restarting(self):
        for bad in (
            lambda q: q.submit(1, 1, 0),  # duplicate
            lambda q: q.submit(1, 1, 2),  # gap
            lambda q: q.submit(1, 1, -1),
            lambda q: q.submit(1, 1, True),
            lambda q: q.done(1, 1, False),
            lambda q: q.done(1, 1, 0.0),
            lambda q: q.done(1, 1, 1),
            lambda q: q.done(1, 2, 0),
            lambda q: q.begin(1, 2, contained=True),
            lambda q: q.seal(1, 1, admission_closed=1),
            lambda q: q.seal(1, True, admission_closed=True),
        ):
            q = Quiescence()
            q.begin(1, 1, contained=True)
            q.submit(1, 1, 0)
            with self.assertRaises(ValueError):
                bad(q)
            q.done(1, 1, 0)
            q.seal(1, 1, admission_closed=True)
            self.assertFalse(q.idle(1, 1))
            q.begin(1, 2, contained=True)
            q.seal(1, 2, admission_closed=True)
            self.assertFalse(q.idle(1, 2))

    def test_replay_and_new_submission_after_closure(self):
        for bad in (
            lambda q: q.begin(1, 1, contained=True),
            lambda q: q.begin(1, 3, contained=True),
            lambda q: q.seal(1, 1, admission_closed=True),
            lambda q: q.done(1, 1, 0),
            lambda q: q.submit(1, 1, 1),
        ):
            q = Quiescence()
            for lane in (1, 2):
                q.begin(lane, 1, contained=True)
                q.submit(lane, 1, 0)
                q.done(lane, 1, 0)
                q.seal(lane, 1, admission_closed=True)
            with self.assertRaises(ValueError):
                bad(q)
            self.assertFalse(q.idle(1, 1))
            self.assertTrue(q.idle(2, 1))

    def test_strict_identity_and_first_generation(self):
        self.q.begin(1, 1, contained=True)
        self.q.seal(1, 1, admission_closed=True)
        for invalid in (False, True, 0, -1, 1.0, '1', None, []):
            self.assertFalse(self.q.idle(invalid, 1))
            self.assertFalse(self.q.idle(1, invalid))
            with self.assertRaises(ValueError):
                self.q.begin(invalid, 2, contained=True)
            with self.assertRaises(ValueError):
                Quiescence().begin(1, invalid, contained=True)
        self.assertTrue(self.q.idle(1, 1))
        with self.assertRaises(ValueError):
            self.q.begin(2, 2, contained=True)
        with self.assertRaises(ValueError):
            self.q.begin(3, 1, contained=1)
        self.assertFalse(self.q.idle(2, 2))
        self.assertFalse(self.q.idle(3, 1))
