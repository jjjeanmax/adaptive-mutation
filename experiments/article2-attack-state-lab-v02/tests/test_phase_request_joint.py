"""Causality and isolation of a passive per-request stream readout."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from phase_request_joint import COLUMNS, Joint, MAX_AGE, Snapshot, UNKNOWN


EMPTY = (2, (6, 6, 6, 6, 6, 6))
FIRST = Snapshot(5, 10, 0, 3, 5)


class EventTimeTests(unittest.TestCase):
    def test_only_local_available_before_or_at_receipt(self):
        j = Joint()
        j.publish(FIRST)
        for at in (0, 5, 9, 10):
            self.assertEqual(j.read(at, 0, 3), (0, (3, 6, 6, 6, 6, 3)))
        self.assertEqual(j.read(11, 0, 3), (0, (3, 0, 3, 5, 6, 6)))

    def test_expiry_counts_from_cut_not_receipt(self):
        self.assertEqual(MAX_AGE, 250_000_000)
        j = Joint()
        j.publish(FIRST)
        edge = FIRST.cut + MAX_AGE
        self.assertEqual(j.read(edge-1, 1, 5), (1, (5, 0, 3, 5, 5, 5)))
        for at in (edge, edge+1, FIRST.ready+MAX_AGE):
            self.assertEqual(j.read(at, 1, 5), (1, (5, 6, 6, 6, 6, 5)))

    def test_snapshot_already_stale_on_arrival(self):
        j = Joint()
        j.publish(Snapshot(0, MAX_AGE, 2, 4, 5))
        self.assertEqual(j.read(MAX_AGE+1, 2, UNKNOWN), EMPTY)
        self.assertTrue(j.valid)

    def test_dispatch_equal_time_readings_before_publication(self):
        j = Joint()
        j.publish(FIRST)
        later = Snapshot(13, 20, 1, 2, 3)
        # A caller publishes strictly earlier deliveries only.
        for line in (0, 1):
            self.assertEqual(j.read(later.ready, line, 5), (line, (5, 0, 3, 5, 5, 5)))
        j.publish(later)
        self.assertEqual(j.read(later.ready+1, 0, 3), (0, (3, 1, 2, 3, 3, 3)))

    def test_unknown_supersedes_each_column_without_revival(self):
        j = Joint()
        j.publish(FIRST)
        self.assertEqual(j.read(11, 0, 6), (0, (6, 0, 3, 5, 5, 5)))
        j.publish(Snapshot(12, 14, 6, 2, 6))
        self.assertEqual(j.read(15, 0, 4), (0, (4, 6, 2, 6, 6, 4)))
        j.publish(Snapshot(16, 20, 6, 6, 6))
        self.assertEqual(j.read(21, 2, 6), EMPTY)


class JointEvidenceTests(unittest.TestCase):
    def test_line_and_phase_are_separate(self):
        self.assertEqual(COLUMNS, ('local', 'strict', 'prior', 'ordinary', 'veto', 'fallback'))
        j = Joint()
        j.publish(FIRST)
        for line in (0, 1, 2):
            self.assertEqual(j.read(11, line, 6), (line, (6, 0, 3, 5, 5, 5)))

    def test_agreement_disagreement_and_missing_sources(self):
        for ordinary in range(7):
            j = Joint()
            j.publish(Snapshot(0, 1, 4, 1, ordinary))
            for local in range(7):
                with self.subTest(local=local, ordinary=ordinary):
                    available = {local, ordinary} - {UNKNOWN}
                    answer = next(iter(available)) if len(available) == 1 else UNKNOWN
                    veto = UNKNOWN if ordinary == UNKNOWN else answer
                    self.assertEqual(j.read(2, 1, local), (1, (local, 4, 1, ordinary, veto, answer)))

    def test_no_readout_or_invalid_state_shared_between_instances(self):
        a, b = Joint(), Joint()
        a.publish(FIRST)
        self.assertEqual(b.read(11, 0, 2), (0, (2, 6, 6, 6, 6, 2)))
        b.publish(Snapshot(5, 12, 5, 4, 3))
        a.publish(FIRST)
        self.assertFalse(a.valid)
        self.assertEqual(b.read(13, 1, 6), (1, (6, 5, 4, 3, 3, 3)))

    def test_invalid_or_nonincreasing_publication_invalidates_scope(self):
        for bad in (None, tuple(FIRST), FIRST, FIRST._replace(cut=4, ready=15),
                    FIRST._replace(cut=5, ready=16), FIRST._replace(cut=8, ready=10),
                    Snapshot(9, 9, 0, 0, 0), Snapshot(12, 11, 0, 0, 0),
                    Snapshot(11, 14, 7, 0, 0), Snapshot(11, 14, 0, -1, 0),
                    Snapshot(11, 14, 0, 0, True), Snapshot(11, 14.0, 0, 0, 0)):
            with self.subTest(snapshot=bad):
                j = Joint()
                j.publish(FIRST)
                j.publish(bad)
                self.assertFalse(j.valid)
                j.publish(Snapshot(20, 21, 1, 2, 3))
                self.assertEqual(j.read(25, 0, 2), EMPTY)

    def test_cannot_inject_late_delivery_into_an_observed_past(self):
        j = Joint()
        j.publish(FIRST)
        j.read(20, 1, 3)
        j.publish(Snapshot(12, 19, 3, 3, 3))
        self.assertFalse(j.valid)
        self.assertEqual(j.read(21, 0, 3), EMPTY)

    def test_invalid_read_never_yields_a_definite_result(self):
        for args in ((10, 0, 3), (12.0, 0, 3), (12, -1, 3), (12, 3, 3),
                     (12, False, 3), (12, 0, 7), (12, 0, -1), (12, 0, True)):
            with self.subTest(args=args):
                j = Joint()
                j.publish(FIRST)
                j.read(11, 0, 3)
                self.assertEqual(j.read(*args), EMPTY)
                self.assertFalse(j.valid)
                self.assertEqual(j.read(13, 0, 3), EMPTY)
