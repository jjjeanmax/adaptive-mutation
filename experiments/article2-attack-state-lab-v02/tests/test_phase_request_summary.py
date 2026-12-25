"""Passive return summaries, lost notifications and strict causal boundaries."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from phase_request_summary import NAMES, Prefix, Reporter, Verified
from phase_request_wake import BURST, MS, Return


START = 400 * MS
END = START + BURST
UNKNOWN = (6,)*5


def report(times, through):
    source = Reporter()
    for seq, at in enumerate(times, 1):
        source.add(at, seq)
    return source.read(through)


def pair(lane=0, status=200):
    v = Verified()
    sources = (Reporter(), Reporter())
    for seq, t in enumerate((200*MS, 210*MS, 220*MS), 1):
        sources[1-lane].add(t, seq)
        v.ingest(t, Return(1-lane, seq, t, 200))
    for seq, code in enumerate((200, status), 1):
        t = START + (seq-1)*MS
        sources[lane].add(t, seq)
        v.ingest(t, Return(lane, seq, t, code))
    return v, sources


def snapshot(sources, through):
    return tuple(s.read(through) for s in sources)


class ReporterTests(unittest.TestCase):
    def test_empty_and_continuous_half_open_snapshots(self):
        r = Reporter()
        self.assertEqual(r.read(0), Prefix(0, 0, -1, False))
        r.add(0, 1)
        self.assertEqual(r.read(1), Prefix(1, 1, 0, False))
        r.add(1, 2)
        r.add(2, 3)
        self.assertEqual(r.read(3), Prefix(3, 3, 2, True))
        self.assertEqual(r.read(250*MS), Prefix(250*MS, 3, 2, True))
        self.assertEqual(r.read(250*MS+1), Prefix(250*MS+1, 3, 2, False))

    def test_third_record_requires_two_strictly_short_gaps(self):
        for gap in (BURST-1, BURST, BURST+1):
            for times in ((0, gap, gap+1), (0, 1, gap+1)):
                self.assertEqual(report(times, END-START+10).triple, gap < BURST)

    def test_lost_or_replayed_input_invalidates_source_permanently(self):
        for seqs in ((2,), (1, 3), (1, 1), (1, 2, 4), (1, True)):
            r = Reporter()
            for t, seq in enumerate(seqs):
                r.add(t, seq)
            self.assertIsNone(r.read(10))
            self.assertIsNone(r.read(11))
            self.assertFalse(r.valid)

    def test_source_forbids_rewriting_history_and_repeated_times(self):
        r = Reporter()
        r.read(5)
        r.add(4, 1)
        self.assertIsNone(r.read(6))
        for read_at in (7, 8):
            r = Reporter()
            r.add(8, 1)
            self.assertIsNone(r.read(read_at))
        r = Reporter()
        r.read(5)
        self.assertIsNone(r.read(5))


class ReturnSummaryTests(unittest.TestCase):
    def test_exact_cut_and_lane_symmetry(self):
        self.assertEqual(NAMES, ('base', 'confirm', 'closed', 'quiet', 'joint'))
        for lane in (0, 1):
            for code in (200, 401):
                v, sources = pair(lane, code)
                v.publish(END-1, snapshot(sources, END-1))
                self.assertEqual(v.evaluate(END-1, 0), (0, 1 if code == 401 else 6, 6, 0, 6))
                self.assertEqual(v.evaluate(END, 0), (0, 1, 6, 0, 6))
                v.publish(END, snapshot(sources, END))
                self.assertEqual(v.evaluate(END, 0), (0, 1, 1, 0, 1))

    def test_lost_third_notification_blocks_false_confirmation(self):
        for lane in (0, 1):
            v, sources = pair(lane)
            sources[lane].add(START+2*MS, 3)
            v.publish(END, snapshot(sources, END))
            self.assertTrue(v.monitor.valid)
            self.assertEqual(v.evaluate(END, 0), (0, 1, 6, 0, 6))

    def test_missing_summary_discards_old_result_and_recovers_on_next_cut(self):
        v, sources = pair()
        v.publish(END, snapshot(sources, END))
        self.assertEqual(v.evaluate(END, 0)[4], 1)
        v.publish(END+1, None)
        self.assertEqual(v.evaluate(END+1, 0), (0, 1, 6, 0, 6))
        v.publish(END+2, snapshot(sources, END+2))
        self.assertEqual(v.evaluate(END+2, 0), (0, 1, 1, 0, 1))

    def test_one_incomplete_source_cannot_validate_either_line(self):
        for lane in (0, 1):
            v, sources = pair()
            sources[lane].add(END-1, sources[lane].n+2)
            parts = snapshot(sources, END)
            self.assertIsNone(parts[lane])
            self.assertIsNotNone(parts[1-lane])
            v.publish(END, parts)
            self.assertFalse(v.monitor.valid)
            self.assertEqual(v.evaluate(END, 0), UNKNOWN)

    def test_index_time_and_cut_must_agree_with_received_entries(self):
        for p in (Prefix(END, 1, START, False), Prefix(END, 2, START+2*MS, False),
                  Prefix(END+1, 2, START+MS, False), Prefix(END-1, 2, START+MS, False),
                  Prefix(END, 2, START+MS, True)):
            with self.subTest(prefix=p):
                v, sources = pair()
                v.publish(END, (p, sources[1].read(END)))
                self.assertFalse(v.monitor.valid)
                self.assertEqual(v.evaluate(END, 0), UNKNOWN)

    def test_repeat_or_regression_detected_across_missing_summary(self):
        for cut, count, last in ((END, 2, START+MS), (END-1, 2, START+MS),
                                 (END+2, 1, START), (END+2, 2, START+2*MS),
                                 (END+2, 3, END-1)):
            v = Verified()
            v.publish(END, (report((START, START+MS), END), report((), END)))
            v.publish(END+1, None)
            v.publish(END+2, (Prefix(cut, count, last, False), report((), cut)))
            self.assertFalse(v.monitor.valid)
            self.assertEqual(v.evaluate(END+2, 0), UNKNOWN)

    def test_freshness_starts_at_cut_and_excludes_50ms(self):
        v, sources = pair()
        v.publish(END+20*MS, snapshot(sources, END))
        self.assertEqual(v.evaluate(END+50*MS-1, 0), (0, 1, 1, 0, 1))
        self.assertEqual(v.evaluate(END+50*MS, 0), (0, 1, 6, 0, 6))

    def test_most_recent_other_channel_must_be_quiet_through_report(self):
        for lane in (0, 1):
            for gap in (250*MS-1, 250*MS, 250*MS+1, None):
                triple = report((START, START+1, START+2), END)
                other = report(() if gap is None else (END-gap,), END)
                v = Verified()
                v.publish(END, (triple, other) if lane == 0 else (other, triple))
                quiet = gap is None or gap >= 250*MS
                self.assertEqual(v.evaluate(END+1, 6), (6, 6, 6, 0, 0) if quiet else UNKNOWN)
                self.assertEqual(v.evaluate(END+2, 3), (3,)*5)

    def test_new_notification_on_idle_line_invalidates_quiet(self):
        v = Verified()
        v.publish(END, (report((START, START+1, START+2), END), report((), END)))
        self.assertEqual(v.evaluate(END, 6), (6, 6, 6, 0, 0))
        v.ingest(END+1, Return(1, 1, END, 200))
        self.assertTrue(v.monitor.valid)
        self.assertEqual(v.evaluate(END+1, 6), UNKNOWN)

    def test_late_notification_contradicts_previously_empty_history(self):
        for missing in (False, True):
            v = Verified()
            v.publish(END, (report((START, START+1, START+2), END), report((), END)))
            if missing:
                v.publish(END+1, None)
            v.ingest(END+2, Return(1, 1, END-1, 200))
            self.assertFalse(v.monitor.valid)
            self.assertEqual(v.evaluate(END+2, 6), UNKNOWN)
            self.assertEqual(v.evaluate(END+2, 0), UNKNOWN)

    def test_late_notification_before_last_must_have_a_smaller_index(self):
        for seq, at, ok in ((2, START+1, True), (3, START+2, True), (3, START+1, False),
                            (2, START+2, False), (2, START+3, False), (4, START+3, False)):
            v = Verified()
            v.publish(END, (report((START, START+1, START+2), END), report((), END)))
            v.ingest(END+1, Return(0, seq, at, 200))
            self.assertEqual(v.monitor.valid, ok)

    def test_no_new_triple_without_increasing_count(self):
        v = Verified()
        v.publish(END, (Prefix(END, 3, START, False), report((), END)))
        self.assertTrue(v.monitor.valid)
        v.publish(END+1, (Prefix(END+1, 3, START, True), report((), END+1)))
        self.assertFalse(v.monitor.valid)
        self.assertEqual(v.evaluate(END+1, 6), UNKNOWN)

    def test_triple_may_expire_without_increasing_count(self):
        v = Verified()
        first = END-250*MS
        times = (first, first+1, first+2)
        v.publish(END, (report(times, END), report((), END)))
        self.assertEqual(v.evaluate(END, 6), (6, 6, 6, 0, 0))
        v.publish(END+1, (report(times, END+1), report((), END+1)))
        self.assertTrue(v.monitor.valid)
        self.assertEqual(v.evaluate(END+1, 6), UNKNOWN)

    def test_quiet_evidence_expires_independently_of_report_age(self):
        v = Verified()
        at = END-240*MS
        v.publish(END, (report((at-2, at-1, at), END), report((), END)))
        self.assertEqual(v.evaluate(at+250*MS, 6), (6, 6, 6, 0, 0))
        self.assertEqual(v.evaluate(at+250*MS+1, 6), UNKNOWN)
