import unittest

from phase_remote_completion439 import Completion, Execution, Head


class RemoteCompletionTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b = Execution(7, 1, 1), Execution(7, 2, 1)
        self.x = Completion()
        for key in (self.a, self.b):
            self.x.begin(key, complete=True)

    def test_terminal_first_and_sibling(self):
        self.x.observe(Head(self.a, 1, True))
        self.assertFalse(self.x.retired(self.a))
        self.x.close(self.a)
        self.x.close(self.b)
        self.assertTrue(self.x.retired(self.a))
        self.assertFalse(self.x.retired(self.b))

    def test_transfer_after_sender_closed(self):
        self.x.close(self.a)
        for step in (2, 3):
            self.assertTrue(self.x.observe(Head(self.a, step, False)))
            self.assertFalse(self.x.retired(self.a))
        self.assertTrue(self.x.observe(Head(self.a, 3, True)))
        self.assertTrue(self.x.retired(self.a))
        self.assertFalse(self.x.observe(Head(self.a, 2, True)))

    def test_gap_requires_snapshot_or_missing_steps(self):
        self.x.close(self.a)
        self.assertFalse(self.x.observe(Head(self.a, 3, True)))
        self.assertFalse(self.x.observe(Head(self.a, 3, False)))
        self.assertFalse(self.x.retired(self.a))
        self.assertTrue(self.x.observe(Head(self.a, 3, True), snapshot=True))
        self.assertTrue(self.x.retired(self.a))

    def test_unknown_coverage(self):
        b = Execution(7, 2, 2)
        self.x.begin(b, complete=False)
        self.x.close(b)
        self.assertFalse(self.x.observe(Head(b, 1, True), snapshot=True))
        self.assertFalse(self.x.retired(b))

    def test_stale_replay_and_group(self):
        a = Execution(7, 1, 2)
        self.x.begin(a, complete=True)
        self.assertFalse(self.x.close(self.a))
        self.x.close(a)
        for other in (self.a, Execution(8, 1, 2)):
            self.assertFalse(self.x.observe(Head(other, 1, True), snapshot=True))
        self.assertFalse(self.x.retired(a))
        with self.assertRaises(ValueError):
            self.x.begin(a, complete=True)

    def test_contradiction_invalidates_claim(self):
        self.x.close(self.a)
        self.x.observe(Head(self.a, 1, True))
        self.assertFalse(self.x.observe(Head(self.a, 1, True)))
        with self.assertRaises(ValueError):
            self.x.observe(Head(self.a, 2, False))
        self.assertFalse(self.x.retired(self.a))

    def test_validation(self):
        for head in (Head(self.a, 1, 1), Head(self.a, 0, False),
                     Head(Execution(7, True, 1), 1, True)):
            with self.assertRaises(ValueError):
                self.x.observe(head, snapshot=True)
        with self.assertRaises(ValueError):
            self.x.begin(Execution(7, 1, 2), complete=None)
