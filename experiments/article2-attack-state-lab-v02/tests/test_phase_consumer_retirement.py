import unittest
from dataclasses import replace
from phase_consumer_retirement import Consumer, Ledger, retired, retired_together, silence_deadline


class TestRetirement(unittest.TestCase):
    def setUp(self):
        self.a, self.b = Consumer(1, 0, 3), Consumer(1, 1, 3)
        self.done = Ledger(self.a, True, True, (0,), (0,))

    def test_scope_and_seal(self):
        self.assertTrue(retired(self.a, self.done))
        for key in (self.b, replace(self.a, material=0), replace(self.a, revision=2)):
            self.assertFalse(retired(key, self.done))
        for change in (dict(sealed=False), dict(complete=False), dict(assigned=(0, 1)),
                       dict(assigned=(0, 0)), dict(finished=(1,)), dict(finished=(0, 0)),
                       dict(assigned=(), finished=())):
            self.assertFalse(retired(self.a, replace(self.done, **change)))

    def test_two_independent_consumers(self):
        other = replace(self.done, consumer=self.b, assigned=(0, 1))
        keys = self.a, self.b
        self.assertFalse(retired_together(keys, (self.done, other)))
        both = self.done, replace(other, finished=(1, 0))
        self.assertTrue(retired_together(keys, both))
        self.assertFalse(retired_together(keys, both[::-1]))
        self.assertFalse(retired_together((self.a, self.a), (self.done, self.done)))

    def test_timer(self):
        for mask in (25, 32, 8, 40):
            self.assertEqual(silence_deadline(mask, 5), 225000005)
        for mask in (0, 1, 2, 4, 16, 63, 64):
            self.assertIsNone(silence_deadline(mask, 5))
