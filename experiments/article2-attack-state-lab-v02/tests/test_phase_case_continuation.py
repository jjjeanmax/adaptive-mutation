import unittest

from phase_case_continuation import ContinuationRisk, change, continuation


class TestFollowup(unittest.TestCase):
    def setUp(self):
        self.x, self.y = ('Machine', 'one'), ('Machine', 'two')
        self.f = ('A', 'detector', 'title', 'technique', 'Machine', 'Impacted')
        self.g = ('B', 'second', 'title', 'technique', 'Machine', 'Related')
        self.events = {
            (1, self.x): [(10, self.f), (12, self.f), (12, self.f), (16, self.g)],
            (1, self.y): [(12, self.g), (15, self.f)],
            (2, self.x): [(11, self.f)],
            (1, ('File', 'one')): [(11, self.g)],
        }

    def check_time(self, d, loss=False):
        return continuation(self.events, 1, (self.y, self.x), 10, d, loss)

    def test_deadline_and_origin_excluded(self):
        self.assertEqual(self.check_time(12), (None, ()))
        self.assertRaises(ValueError, self.check_time, 10)

    def test_first_complete_batch_not_next_row(self):
        self.assertEqual(self.check_time(17), (12, ((self.x, self.f), (self.y, self.g))))

    def test_tick_loss_across_objects(self):
        self.assertEqual(self.check_time(15, True), (None, ()))
        self.assertEqual(self.check_time(16, True), (15, ((self.y, self.f),)))

    def test_organization_and_type(self):
        self.assertEqual(continuation(self.events, 2, (self.y,), 10, 50), (None, ()))
        self.assertEqual(continuation(self.events, 1, (('User', 'one'),), 10, 50), (None, ()))

    def test_absence_vs_repetition(self):
        self.assertIsNone(change((self.f,), ()))
        self.assertEqual(change((self.f,), ((self.x, self.f),)), 0)
        self.assertEqual(change((self.f,), ((self.x, self.g),)), 15)

    def test_role_is_scoped_to_type(self):
        other = self.g[:4] + ('User', 'Related')
        self.assertEqual(change((self.f, other), ((self.x, self.g),)), 12)

    def test_delayed_outcome_and_smoothing(self):
        model = ContinuationRisk()
        with self.assertRaises(ValueError):
            model.add((self.f,), 0, True, 15, 15)
        self.assertEqual(model.forecast((self.f,), None), (1, 2))
        model.add((self.f,), 0, True, 14, 15)
        self.assertEqual(model.forecast((self.f,), None), (2, 3))
        self.assertEqual(model.forecast((self.f,), 0), (23, 33))
        self.assertEqual(model.forecast((self.f,), 15), (20, 30))
