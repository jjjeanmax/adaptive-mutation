import unittest

from phase_request_directory_context import ALL, Prefix, candidates


class DirectoryTests(unittest.TestCase):
    def test_confirmed_previous(self):
        self.assertEqual(candidates(3, Prefix(True, False, True, True, True)), (3, 3, 1, 1))

    def test_hole(self):
        self.assertEqual(candidates(3, Prefix(True, False, True, False, True)), (3, 3, 1, 3))
        self.assertEqual(candidates(ALL, Prefix(True, True, False, False, True)),
                         (ALL, ALL, 1, ALL))

    def test_no_invented_start(self):
        self.assertEqual(candidates(3, Prefix(True, False, False, True, True)), (3,) * 4)

    def test_frozen_on_invalid_binding(self):
        for mask in range(1, ALL+1):
            self.assertEqual(candidates(mask, Prefix(True, True, False, True, False)), (mask,) * 4)
            self.assertEqual(candidates(mask, Prefix(False, False, True, True, True)), (mask,) * 4)

    def test_never_overrule_singleton(self):
        self.assertEqual(candidates(2, Prefix(True, True, False, True, True)), (2, 3, 2, 2))

    def test_lab_counterexample(self):
        # A first lookup can already be part of q1 on another schedule.
        self.assertFalse(candidates(ALL, Prefix(True, True, False, True, True))[-1] & 2)

    def test_reject_ill_formed(self):
        with self.assertRaises(ValueError):
            Prefix(True, True, True, True, True)
        with self.assertRaises(ValueError):
            Prefix(1, True, False, True, True)
        for mask in (None, True, 0, 64):
            with self.assertRaises(ValueError):
                candidates(mask, Prefix(True, True, False, True, True))
