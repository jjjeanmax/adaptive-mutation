"""Causality of the passive two-channel inactivity and confirmation rules."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from phase_request_wake import BURST, IDLE, LIFETIME, MS, NAMES, Return, Wake


START = 400 * MS
QUIET = (0, 0, 0, 0)
TENTATIVE = (0, 6, 1, 6)
CONFIRMED = (0, 6, 1, 1)


def background(lane=0, seqs=(1, 2, 3), times=None, offset=0):
    monitor = Wake()
    if times is None:
        times = (100*MS, 115*MS, 130*MS)
    for seq, at in zip(seqs, times, strict=True):
        monitor.ingest(at+offset, Return(1-lane, seq, at+offset, 200))
    return monitor


def wake(lane=0, offset=0, status=200, delay=0, seq=1):
    m = background(lane, offset=offset)
    m.ingest(START+offset+delay, Return(lane, seq, START+offset, status))
    return m


class CausalWakeTests(unittest.TestCase):
    def test_symmetry_and_time_translation_without_roles(self):
        self.assertEqual(NAMES, ('base', 'suspend', 'wake', 'confirm'))
        self.assertEqual(Return._fields, ('lane', 'seq', 'at', 'status'))
        for lane in (0, 1):
            for offset in (0, 10**18):
                m = wake(lane, offset)
                t = START+offset
                self.assertEqual(m.evaluate(t, 0), TENTATIVE)
                m.ingest(t+1, Return(lane, 2, t+1, 401))
                self.assertEqual(m.evaluate(t+1, 0), CONFIRMED)

    def test_first_delayed_return_uses_original_time(self):
        m = background()
        self.assertEqual(m.evaluate(START+30*MS, 0), QUIET)
        m.ingest(START+40*MS, Return(0, 1, START, 200))
        self.assertEqual(m.evaluate(START+40*MS, 0), TENTATIVE)
        self.assertEqual(m.evaluate(START+100*MS-1, 0), TENTATIVE)
        self.assertEqual(m.evaluate(START+100*MS, 0), QUIET)
        self.assertEqual(wake(delay=LIFETIME).evaluate(START+LIFETIME, 0), QUIET)

    def test_no_access_to_later_arrivals_or_equal_time_background(self):
        for when in (START-1, START, START+1):
            m = background(times=(START-3, START-2, when))
            m.ingest(START+2, Return(0, 1, START, 200))
            self.assertEqual(m.evaluate(START+2, 0), TENTATIVE if when < START else QUIET)
        m = background(seqs=(1, 2), times=(START-3, START-2))
        m.ingest(START, Return(0, 1, START, 200))
        self.assertEqual(m.evaluate(START, 0), QUIET)
        m.ingest(START+1, Return(1, 3, START-1, 200))
        self.assertEqual(m.evaluate(START+1, 0), QUIET)

    def test_idle_boundary_on_waking_and_background_channels(self):
        self.assertEqual((IDLE, BURST, LIFETIME), (350_000_000, 25_000_000, 100_000_000))
        for gap in (IDLE-1, IDLE, IDLE+1):
            m = background()
            m.ingest(START-1, Return(0, 1, START-gap, 503))
            m.ingest(START, Return(0, 2, START, 200))
            self.assertEqual(m.evaluate(START, 0), TENTATIVE if gap >= IDLE else QUIET)
            times = tuple(START-gap+i for i in range(3))
            m = background(times=times)
            m.ingest(START, Return(0, 1, START, 200))
            self.assertEqual(m.evaluate(START, 0), TENTATIVE if gap <= IDLE else QUIET)

    def test_background_requires_three_consecutive_returns_with_short_gaps(self):
        for seqs in ((1, 3, 4), (1, 2, 4), (2, 3, 4)):
            m = background(seqs=seqs)
            m.ingest(START, Return(0, 1, START, 200))
            self.assertEqual(m.evaluate(START, 0), TENTATIVE if seqs == (2, 3, 4) else QUIET)
        for gap in (BURST-1, BURST, BURST+1):
            m = background(times=(100*MS, 100*MS+gap, 100*MS+gap+1))
            m.ingest(START, Return(0, 1, START, 200))
            self.assertEqual(m.evaluate(START, 0), TENTATIVE if gap < BURST else QUIET)

    def test_200_waits_until_25ms_but_401_confirms_on_receipt(self):
        for status in (200, 401):
            m = wake()
            self.assertEqual(m.evaluate(START+10*MS, 0), TENTATIVE)
            m.ingest(START+12*MS, Return(0, 2, START+4*MS, status))
            for at in (START+12*MS, START+BURST-1):
                self.assertEqual(m.evaluate(at, 0), CONFIRMED if status == 401 else TENTATIVE)
            self.assertEqual(m.evaluate(START+BURST, 0), CONFIRMED)
            self.assertEqual(m.evaluate(START+LIFETIME-1, 0), CONFIRMED)
            self.assertEqual(m.evaluate(START+LIFETIME, 0), QUIET)

    def test_second_gap_strictly_less_than_25ms_and_measured_at_source(self):
        for gap in (BURST-1, BURST, BURST+1):
            m = wake()
            m.ingest(START+40*MS, Return(0, 2, START+gap, 200))
            self.assertEqual(m.evaluate(START+40*MS, 0), CONFIRMED if gap < BURST else QUIET)

    def test_third_return_cancels_both_confirmation_paths(self):
        for status in (200, 401):
            m = wake()
            m.ingest(START+1, Return(0, 2, START+1, status))
            m.ingest(START+2, Return(1, 4, START+2, 200))
            self.assertEqual(m.evaluate(START+2, 0), CONFIRMED if status == 401 else TENTATIVE)
            m.ingest(START+3, Return(0, 3, START+3, 200))
            self.assertEqual(m.evaluate(START+3, 0), QUIET)
            self.assertEqual(m.evaluate(START+BURST, 0), QUIET)

    def test_missing_sequence_or_incompatible_status_cannot_confirm(self):
        for m in (wake(seq=2), wake(status=401), wake(status=503)):
            self.assertTrue(m.valid)
            self.assertEqual(m.evaluate(START, 0), QUIET)
        m = background()
        m.ingest(START-1, Return(0, 1, START-IDLE, 200))
        m.ingest(START, Return(0, 3, START, 200))
        self.assertTrue(m.valid)
        self.assertEqual(m.evaluate(START, 0), QUIET)
        for seq, status in ((3, 200), (3, 401), (2, 503)):
            m = wake()
            m.ingest(START+1, Return(0, seq, START+1, status))
            self.assertTrue(m.valid)
            self.assertEqual(m.evaluate(START+BURST, 0), QUIET)

    def test_unknown_base_and_definite_active_base(self):
        for active in range(1, 6):
            m = wake()
            self.assertEqual(m.evaluate(START, 6), (6, 6, 1, 6))
            self.assertEqual(m.evaluate(START+1, active), (active,)*4)
            self.assertEqual(m.evaluate(START+2, 0), QUIET)

    def test_invalid_input_poisoning_is_local_to_one_instance(self):
        for item in (None, (0, 2, START+1, 200), Return(0, 2, START+2, 200),
                     Return(0, 2, START, 200), Return(0, 1, START+1, 200),
                     Return(1, 5, -1, 200), Return(2, 2, START+1, 200),
                     Return(False, 2, START+1, 200), Return(0, 2, START+1, 200.0),
                     Return(0, 2, START+1, 99), Return(0, 2, START+1, 600)):
            with self.subTest(item=item):
                m = wake()
                m.ingest(START+1, item)
                self.assertFalse(m.valid)
                self.assertEqual(m.evaluate(START+2, 0), (6,)*4)
        self.assertEqual(wake().evaluate(START, 0), TENTATIVE)

    def test_bad_evaluation_does_not_reactivate_later(self):
        for args in ((START-1, 0), (float(START), 0), (START, -1), (START, 7), (START, True)):
            m = wake()
            self.assertEqual(m.evaluate(*args), (6,)*4)
            self.assertFalse(m.valid)
            self.assertEqual(m.evaluate(START+1, 0), (6,)*4)
