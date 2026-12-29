"""Only local fixture documents. No clock measurements or network calls."""
from itertools import combinations
from multiprocessing import Pipe
import unittest

from phase_assignment_floor import FloorOwner
from phase_assignment_release import Revision
from phase_source_rows import SOURCE, unpack

INITIAL = Revision(5, 2, 1, tuple(range(8)))
CORE = INITIAL.rows[2:]
DOC = SOURCE.pack(*range(32))


def owner(rows=CORE, times=(1, 2, 3)):
    return FloorOwner(INITIAL, 7, rows, DOC, start=2, end=4, clock=iter(times).__next__)


def release(a, key=None, request=INITIAL.rows):
    return a.delivery.release(a.key if key is None else key, 5, 2, 7, request)


class TestFloor(unittest.TestCase):
    def test_serialized_and_consumed(self):
        a = owner()
        receiver, sender = Pipe(duplex=False)
        with receiver, sender:
            sender.send_bytes(release(a))
            self.assertEqual(unpack(receiver.recv_bytes()),
                             tuple((i, 2*i, 2*i+1) for i in CORE))
            self.assertEqual(release(a), b"")

    def test_any_uncommitted_replacement(self):
        # C(10,2) includes both unchanged, either replaced, and both replaced.
        extras = [x for x in range(16) if x not in CORE]
        for pair in combinations(extras, 2):
            a = owner()
            new = Revision(5, 2, 2, CORE[::-1] + pair)
            self.assertEqual(a.amend(new), new)
            self.assertEqual(tuple(x[0] for x in unpack(release(a))), CORE)

    def test_reject_removal_and_preserve_number(self):
        a = owner()
        for lost in CORE:
            wrong = tuple(8 if x == lost else x for x in INITIAL.rows)
            with self.assertRaises(ValueError):
                a.amend(Revision(5, 2, 2, wrong))
        a.amend(Revision(5, 2, 2, (12, 14) + CORE))
        with self.assertRaises(ValueError):
            a.amend(Revision(5, 2, 3, tuple(range(8, 16))))
        self.assertEqual(len(unpack(release(a))), 6)

    def test_wrong_job_or_version_or_order(self):
        for args in ((6, 2, 2), (5, 3, 2), (5, 2, 1), (5, 2, 3)):
            with self.assertRaises(ValueError):
                owner().amend(Revision(*args, INITIAL.rows))

    def test_no_authority_can_replace_all(self):
        a = owner(None)
        a.amend(Revision(5, 2, 2, tuple(range(8, 16))))
        self.assertEqual(release(a), b"")

    def test_incomplete_or_foreign_authority(self):
        for rows in ((), (3, 3), (10,), (True,), [1, 2]):
            with self.assertRaises(ValueError):
                owner(rows)
        for key in (None, object(), owner().key):
            a = owner()
            self.assertEqual(a.delivery.release(key, 5, 2, 7, INITIAL.rows), b"")
            self.assertEqual(release(a), b"")

    def test_foreign_request(self):
        for scope in ((4, 2, 7), (5, 3, 7), (5, 2, 8), (5, 2, 7.0)):
            a = owner()
            self.assertEqual(a.delivery.release(a.key, *scope, CORE), b"")

    def test_expired_or_rewound_clock(self):
        for times in ((1, 1), (1, 4), (1, 3, 4), (1, 3, 2), (1, None), (1, 2, True)):
            self.assertEqual(release(owner(times=times)), b"")
        for t in (2, 3, False):
            with self.assertRaises(ValueError):
                owner(times=(t,))

    def test_only_requested(self):
        self.assertEqual(unpack(release(owner(), request=(4, 1, 0))), ((4, 8, 9),))
        for req in ((), (0, 1), (2, 2), (True,), (16,)):
            self.assertEqual(release(owner(), request=req), b"")


if __name__ == "__main__":
    unittest.main()
