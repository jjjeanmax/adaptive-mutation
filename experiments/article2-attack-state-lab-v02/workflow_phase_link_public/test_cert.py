import unittest

from .cert import complete_pairs


class EventPairTests(unittest.TestCase):
    def test_complete_ordered_intervals(self):
        events = {4: [('off', 'b')], 1: [('on', 'a')], 6: [('on', 'c')]}
        self.assertEqual(complete_pairs(events, 'on', 'off'), [(1, 4, 'a', 'b')])

    def test_ambiguity_is_not_resolved_by_guessing(self):
        for events in (
            {1: [('on', 'a')], 2: [('on', 'b')], 3: [('off', 'c')]},
            {1: [('on', 'a')], 2: [('on', 'b'), ('off', 'c')], 3: [('off', 'd')]},
            {1: [('off', 'b')], 2: [('on', 'c')]},
        ):
            with self.subTest(events=events):
                self.assertEqual(complete_pairs(events, 'on', 'off'), [])
