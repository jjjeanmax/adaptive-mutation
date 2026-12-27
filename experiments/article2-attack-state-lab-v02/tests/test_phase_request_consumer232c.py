import unittest

from phase_request_consumer232c import LocalConsumer, project, Report, Task


A = Task('numeric', 'pair', '1', 'scope', 'mono', 'sum')
B = A._replace(version='2')
FIRST = Report(A, 'unknown', 8)


class ConsumerTest(unittest.TestCase):
    def test_expired_snapshot_is_not_authority(self):
        local = LocalConsumer()
        handle = object()
        local.enter(handle, A)
        earlier = local.snapshot(handle)
        self.assertEqual(local.apply(A, FIRST, handle, earlier)[2], (8, 63, 8, 8))
        local.leave(handle)
        stale = local.apply(A, FIRST, handle, earlier)
        self.assertEqual(stale[2:], ((8, 63, 63, 8), 'unconfirmed', 'occupied'))
        self.assertEqual(local.totals(), [[2, 0], [0, 2], [1, 1], [2, 0]])
        with self.assertRaises(ValueError):
            local.enter(handle, B)
        with self.assertRaises(ValueError):
            local.enter(object(), A)

    def test_wrong_version_and_lock_contention(self):
        local = LocalConsumer()
        a, b = object(), object()
        local.enter(a, A)
        local.enter(b, B)
        self.assertEqual(local.apply(A, FIRST, b, B)[2], (8, 63, 63, 63))
        self.assertEqual(local.apply(B, FIRST, b, B)[3], 'unbound')
        with local._lock:
            self.assertIsNone(local.snapshot(a))
            self.assertEqual(local.apply(A, FIRST, a, A)[3], 'unconfirmed')
        self.assertEqual(local.apply(A, FIRST, None, A)[3], 'unconfirmed')

    def test_only_real_prior_receipt_supports_completion(self):
        self.assertEqual(project(FIRST, A), (63, 'unconfirmed'))
        self.assertEqual(project(FIRST._replace(status='completed'), A), (63, 'incomplete'))
        done = Report(A, 'completed', 63)
        self.assertEqual(project(done, A, A), (63, 'completed'))
        self.assertEqual(project(done, B, B), (63, 'unbound'))
        self.assertEqual(project(Report(A, 'incomplete', 63), A, A), (63, 'incomplete'))
        self.assertEqual(project(FIRST._replace(remaining=True), A, A), (63, 'unbound'))
