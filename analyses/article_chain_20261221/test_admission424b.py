import unittest
from threading import Barrier, Thread
from time import perf_counter_ns

from admission424b import Ticket


class TestTicket(unittest.TestCase):
    def setUp(self):
        self.t = Ticket()
        # Equal by value and unhashable. Only object identity matters.
        self.a, self.b, self.owner, self.other = [1], [1], [2], [2]
        self.t.assign(self.a, self.owner)

    def test_only_first_valid_mask_and_exact_pair(self):
        for bad in (None, 0, False, True, 64, -1, 1.0, '8'):
            self.assertFalse(self.t.receive(self.a, self.owner, bad))
        self.assertFalse(self.t.receive(self.b, self.owner, 1))
        self.assertFalse(self.t.receive(self.a, self.other, 1))
        before = perf_counter_ns()
        self.assertTrue(self.t.receive(self.a, self.owner, 63))
        after = perf_counter_ns()
        self.assertFalse(self.t.receive(self.a, self.owner, 1))
        mask, at = self.t.take(self.a, self.owner)
        self.assertEqual(mask, 63)
        self.assertLessEqual(before, at)
        self.assertLessEqual(at, after)
        self.assertIsNone(self.t.take(self.a, self.owner))
        self.assertFalse(self.t.receive(self.a, self.owner, 2))

    def test_empty_pickup_is_final(self):
        self.assertIsNone(self.t.take(self.a, self.owner))
        self.assertFalse(self.t.receive(self.a, self.owner, 8))
        self.t.cancel()
        with self.assertRaises(ValueError):
            self.t.assign(self.b, self.owner)

    def test_wrong_owner_at_pickup_cannot_receive_or_reopen(self):
        self.assertTrue(self.t.receive(self.a, self.owner, 4))
        self.assertIsNone(self.t.take(self.a, self.other))
        self.assertIsNone(self.t.take(self.a, self.owner))
        self.assertFalse(self.t.receive(self.a, self.owner, 2))

    def test_replace_then_return_to_same_owner(self):
        self.t.receive(self.a, self.owner, 8)
        self.t.assign(self.b, self.other)
        self.t.receive(self.b, self.other, 4)
        new = [1]
        self.t.assign(new, self.owner)
        for stale, user in ((self.a, self.owner), (self.b, self.other)):
            self.assertFalse(self.t.receive(stale, user, 2))
            self.assertIsNone(self.t.take(stale, user))
            with self.assertRaises(ValueError):
                self.t.assign(stale, self.owner)
        self.assertTrue(self.t.receive(new, self.owner, 1))
        self.assertEqual(self.t.take(new, self.owner)[0], 1)

    def test_cancel_discards_and_forbids_reuse(self):
        self.t.receive(self.a, self.owner, 8)
        self.t.cancel()
        self.assertIsNone(self.t.take(self.a, self.owner))
        self.assertFalse(self.t.receive(self.a, self.owner, 4))
        for pair in ((None, self.owner), (self.b, None), (self.a, self.other)):
            with self.assertRaises(ValueError):
                self.t.assign(*pair)
        self.t.assign(self.b, self.owner)
        self.assertIsNone(self.t.take(self.b, self.owner))

    def test_racing_receive_and_pickup_have_one_order(self):
        gate = Barrier(2, timeout=5)
        accepted = []

        def publish():
            gate.wait()
            accepted.append(self.t.receive(self.a, self.owner, 16))

        worker = Thread(target=publish)
        worker.start()
        gate.wait()
        result = self.t.take(self.a, self.owner)
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(accepted, [result is not None])
        if result is not None:
            self.assertEqual(result[0], 16)
        self.assertIsNone(self.t.take(self.a, self.owner))

    def test_racing_reassignment_discards_old_result_in_either_order(self):
        gate = Barrier(2, timeout=5)
        attempts = []

        def late():
            gate.wait()
            attempts.append(self.t.receive(self.a, self.owner, 32))

        worker = Thread(target=late)
        worker.start()
        gate.wait()
        self.t.assign(self.b, self.owner)
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(attempts), 1)
        self.assertTrue(self.t.receive(self.b, self.owner, 16))
        self.assertEqual(self.t.take(self.b, self.owner)[0], 16)


if __name__ == '__main__':
    unittest.main()
