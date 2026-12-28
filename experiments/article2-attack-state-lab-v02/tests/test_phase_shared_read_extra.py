"""Cross-check cause attribution with a finite two-consumer model.

These tests do not depend on the experiment archive, timers or a database.
"""
from itertools import product
import unittest

from phase_consumer_dependency import Link, Snapshot
from phase_consumer_revision import Assignment, Evidence, Owner, Reserve, Scope, Waiting
from phase_request_arrival import Call
from phase_request_handler_history import CATALOG
from phase_shared_read import Batch, LocalCopy, Requirement, initiator


CALL = Call("read", "before", "GET", 0, CATALOG)


def example(versions, demands, scheduled=False, generation=2):
    # Task, receipt and slot have deliberately unrelated names. Both clients
    # consume the same future and have occupied rows. Owner and cache order
    # need not coincide with the order in which the clients started waiting.
    scopes = tuple(Scope("session", task, attempt, "resource", 3, "host",
                         "future", generation)
                   for task, attempt in (("x", "one"), ("a", "two")))
    rows = (Reserve("left", "second", True), Reserve("right", "first", True))
    owner = Owner("session", "resource", 3, "host", generation, 4, 5, True, rows[::-1])
    requirements = []
    copies = []
    for scope, row, version, minimum in zip(scopes, rows, versions, demands, strict=True):
        assignment = Assignment(scope, CALL, row.receipt, 1, 3)
        link = Link("host", scope.task, "resource", 3, "future")
        status = Snapshot(link, 6, True, 7, True, 8, True)
        waiting = Waiting(scope, CALL, row.slot, status)
        requirements.append(Requirement(Evidence(owner, assignment, waiting), minimum))
        copies.append(LocalCopy(scope, row.slot, version, 6))
    return scopes, Batch(tuple(requirements), tuple(copies[::-1]), scheduled, 9, 10)


def expected(scopes, versions, demands, scheduled):
    """Ask whether removing each party suppresses an otherwise necessary read."""
    def dispatch(keep):
        return scheduled or not all(versions[i] >= demands[i] for i in keep)

    actual = dispatch((0, 1))
    if actual and not dispatch(()) and dispatch((0,)) != dispatch((1,)):
        return scopes[0 if dispatch((0,)) else 1].task
    return None


class TestIndependentSharedRead(unittest.TestCase):
    def test_all_four_version_pairs_and_scheduler(self):
        for a, b, x, y, scheduled in product(range(4), range(4), range(4),
                                             range(4), (False, True)):
            versions, demands = (a, b), (x, y)
            scopes, batch = example(versions, demands, scheduled)
            oracle = expected(scopes, versions, demands, scheduled)
            with self.subTest(cache=versions, demands=demands, scheduled=scheduled):
                self.assertEqual(initiator(scopes, CALL, 11, (batch,)), oracle)
                flipped = batch._replace(requests=batch.requests[::-1])
                self.assertEqual(initiator(scopes[::-1], CALL, 11, (flipped,)), oracle)

    def test_revision_reverses_cause_but_mixed_inputs_must_abstain(self):
        previous, old = example((1, 1), (2, 1), generation=1)
        current, new = example((1, 1), (1, 2), generation=2)
        self.assertEqual(initiator(previous, CALL, 11, (old,)), previous[0].task)
        self.assertEqual(initiator(current, CALL, 11, (new,)), current[1].task)
        self.assertIsNone(initiator(current, CALL, 11, (old,)))
        for field in ("copies", "requests"):
            for i in range(2):
                mixed = list(getattr(new, field))
                mixed[i] = getattr(old, field)[i]
                batch = new._replace(**{field: tuple(mixed)})
                self.assertIsNone(initiator(current, CALL, 11, (batch,)))

    def test_newer_copy_than_seal_is_not_evidence(self):
        scopes, batch = example((1, 1), (2, 1))
        for i in range(2):
            copies = list(batch.copies)
            copies[i] = copies[i]._replace(observed=batch.sealed + 1)
            mixed = batch._replace(copies=tuple(copies))
            self.assertIsNone(initiator(scopes, CALL, 11, (mixed,)))

    def test_consistent_wrong_minima_are_indistinguishable(self):
        # If both minimum fields are wrong together, the observation is
        # identical to another valid job. A local consistency test cannot
        # recover which owner actually needed a new version.
        scopes, original = example((1, 1), (2, 1))
        _, other = example((1, 1), (1, 2))
        swapped = tuple(req._replace(minimum=m)
                        for req, m in zip(original.requests, (1, 2), strict=True))
        self.assertEqual(original._replace(requests=swapped), other)
        self.assertNotEqual(initiator(scopes, CALL, 11, (other,)),
                            initiator(scopes, CALL, 11, (original,)))
