import unittest

from phase_trigger_context import Trigger, TriggerHistory, Signals


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.h = TriggerHistory(42)
        self.first = Trigger(9, 'push', 42, 'a')

    def test_strict_prefix_even_on_tie(self):
        expected = Signals(True, True, True, True, 'push')
        self.assertEqual(self.h.register(0, [self.first] * 2), [expected, expected])
        self.assertEqual(self.h.register(1, [self.first]),
                         [Signals(False, False, False, True, 'push')])

    def test_trigger_and_branch_independent(self):
        self.h.register(0, [self.first])
        self.assertEqual(self.h.register(1, [self.first._replace(kind='pull_request'),
                                             self.first._replace(branch='b')]),
                         [Signals(False, True, False, True, 'pull_request'),
                          Signals(False, False, True, True, 'push')])

    def test_source_disambiguates_homonyms(self):
        self.h.register(0, [self.first])
        self.assertEqual(self.h.register(1, [self.first._replace(source=17)]),
                         [Signals(False, False, True, False, 'push')])

    def test_incomplete_registration_cannot_create_novelty(self):
        self.h.register(0, [self.first])
        self.h.register(1, [Trigger(None, None, None, None)])
        observed, uncertain = self.h.register(2, [self.first, self.first._replace(actor=12)])
        self.assertEqual(observed, Signals(False, False, False, True, 'push'))
        self.assertEqual(uncertain, Signals(None, None, None, True, 'push'))

    def test_missing_branch_affects_only_one_signal(self):
        self.assertEqual(self.h.register(0, [self.first._replace(branch=None)]),
                         [Signals(True, True, None, True, 'push')])
        self.assertEqual(self.h.register(1, [self.first]),
                         [Signals(False, False, None, True, 'push')])

    def test_validation_is_atomic(self):
        for bad in (self.first._replace(actor=False), self.first._replace(branch='')):
            with self.assertRaises(ValueError):
                self.h.register(1, [self.first, bad])
        self.assertTrue(self.h.register(1, [self.first])[0].actor_new)
        for t in (0, 1):
            with self.assertRaises(ValueError):
                self.h.register(t, [self.first])
