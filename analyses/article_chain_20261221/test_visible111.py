"""Fictional, dense packet schedules. No archive or external service required."""
from collections import Counter
from decimal import Decimal, localcontext
from random import Random
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from visible111 import DUE, HORIZON, STEP, visible
import duration101 as old


def grid(changes=None, clock=None, default=6):
    """Keys are tick indices on the full schedule (tick four is 200 ms)."""
    changes = changes or {}
    clock = clock or (lambda k: k*STEP+1)
    rows = []
    for tick in range(4, 481):
        off, q = changes.get(tick, (0, default))
        rows.append((tick*STEP, clock(tick+off), None, off, q))
    return rows


class Visible(unittest.TestCase):
    def test_fractional_boundaries_exact_durations_and_no_resurrection(self):
        rows = grid({4: (0, 0), 5: (0, 5), 7: (0, 0)})
        ts = [Decimal("0.125"), Decimal("220000000.75"), Decimal("355000000.5")]
        counts = visible(rows, (ts, [0, 5, 0]))
        self.assertEqual(counts["unlabelled_ns"], ts[0])
        self.assertEqual(counts["q0_initial_ns"], Decimal("200000000.875"))
        self.assertEqual(counts["q0_expired_ns"], 0)
        self.assertEqual(counts["q0_correct_ns"], Decimal("65000000.25"))
        self.assertEqual(counts["q5_correct_ns"], STEP)
        self.assertEqual(counts["q5_wrong_ns"], Decimal("34999999.75"))
        self.assertEqual(counts["q5_unknown_ns"], STEP)
        self.assertEqual(counts["q0_wrong_ns"], 0)
        self.assertEqual(counts["q45_n"], 0)
        self.assertEqual(counts["q0_ns"]+counts["q5_ns"]+counts["unlabelled_ns"], HORIZON)
        for key in ("q0", "q5"):
            self.assertEqual(counts[key+"_ns"], sum(counts[key+"_"+s+"_ns"]
                             for s in ("correct", "wrong", "unknown", "none")))

    def test_equal_boundary_request_is_ineligible_but_newer_counts_once(self):
        ref = ([0, 5*STEP, 8*STEP], [4, 5, 0])
        one = visible(grid({5: (0, 5)}), ref)
        self.assertEqual(one["q5_correct_ns"], STEP)
        self.assertEqual(one["q45_miss"], 1)
        many = visible(grid(default=5), ref)
        self.assertEqual(many["q45_hit"], 1)
        self.assertEqual(many["q45_hit_delay_ns"], STEP+1)

    def test_explicit_unknown_supersedes_older_reply_in_same_or_later_packet(self):
        ref = ([0, 4*STEP, 9*STEP], [4, 5, 0])
        for off in (1, 2):
            c = visible(grid({5: (off, 5)}), ref)
            self.assertEqual(c["q45_miss"], 1)
            self.assertEqual(c["q5_correct_ns"], 0)
            self.assertEqual(c["q5_initial_ns"], 1)
            self.assertEqual(c["q5_unknown_ns"], 5*STEP-1)
        held = visible(grid({5: (1, 5), 6: (1, 6)}), ref)
        self.assertEqual(held["q45_hit"], 1)
        self.assertEqual(held["q5_correct_ns"], STEP)

    def test_transition_deadline_inclusive_but_new_phase_end_exclusive(self):
        rows = grid({10: (0, 5)})
        for boundary, stop, field in (
            (5*STEP+1, 12*STEP, "hit"),
            (5*STEP, 12*STEP, "late"),
            (5*STEP+1, 10*STEP+1, "miss"),
        ):
            c = visible(rows, ([0, boundary, stop], [4, 5, 0]))
            self.assertEqual(c["q45_"+field], 1)
            self.assertEqual(c["q45_n"], 1)
            self.assertEqual(c["q45_hit_delay_ns"], DUE if field == "hit" else 0)

    def test_receipt_at_request_deadline_has_no_holding_time(self):
        # q4 is held up to 450 ms, then the receiver has no valid answer.
        # The q5 request at 250 ms arrives exactly at its own expiry.
        def clock(k):
            return k*STEP + (1 if k == 4 else DUE if k == 5 else DUE-1)
        rows = grid({4: (0, 4), 5: (0, 5)}, clock)
        c = visible(rows, ([0, 220000000, 600000000], [4, 5, 0]))
        self.assertEqual(c["q45_miss"], 1)
        self.assertEqual(c["q5_wrong_ns"], 230000000)
        self.assertEqual(c["q5_correct_ns"], 0)
        self.assertEqual(c["q5_expired_ns"], 149999998)
        self.assertEqual(c["q5_none_ns"], c["q5_expired_ns"])
        self.assertEqual(c["q5_unknown_ns"], 2)

    def test_no_answer_before_horizon_and_separate_transitions(self):
        ref = ([0, 5*STEP, 8*STEP, 9*STEP, HORIZON-1, HORIZON], [4, 5, 4, 5, 4, 5])
        none = visible(grid(clock=lambda k: HORIZON+k), ref)
        self.assertEqual(none["q5_initial_ns"], none["q5_ns"])
        self.assertEqual(none["q45_miss"], 2)
        two = visible(grid({6: (0, 5), 10: (0, 5)}), ref)
        self.assertEqual(two["q45_n"], 2)
        self.assertEqual(two["q45_hit"], 2)
        self.assertEqual(two["q45_hit_delay_ns"], 2*(STEP+1))
        terminal = visible(grid({480: (0, 5)}), ([0, HORIZON-STEP], [4, 5]))
        self.assertEqual(terminal["q45_miss"], 1)
        self.assertEqual(terminal["q5_correct_ns"], 0)

    def test_independent_integer_intersection_over_reordered_requests(self):
        rng = Random(111)
        with localcontext() as ctx:
            ctx.prec = 60
            for _ in range(10):
                by_tick = {i: (rng.randrange(min(3, 481-i)), rng.choice((0, 4, 5, 6)))
                           for i in range(4, 481)}
                stamps = {}
                free = 0
                for tick in range(4, 481):
                    free = max(free, tick*STEP) + rng.randrange(1, 90_000_000)
                    stamps[tick] = free
                calls = grid(by_tick, stamps.__getitem__)
                ts = [Decimal(rng.randrange(1, 15))/10+i*600_000_000 for i in range(40)]
                qs = [4, 5, 0, 5]*10
                seen = visible(calls, (ts, qs))
                phases = [Counter() for q in range(6)]
                switches = {}
                old.observe(old.intervals(ts, qs, HORIZON),
                            [(at, cut, q) for cut, at, _, _, q in calls],
                            Counter(), phases, switches)
                for q in (0, 5):
                    for column, field in (("nothing", "initial"), ("expired", "expired"),
                                          ("correct", "correct"), ("wrong", "wrong"),
                                          ("unknown", "unknown")):
                        self.assertEqual(seen[f"q{q}_{field}_ns"]*old.SCALE, phases[q][column])
                self.assertEqual(seen["q45_hit"], switches["q45"]["hit"])
                self.assertEqual(seen["q45_n"], switches["q45"]["n"])

    def test_invalid_schedule_or_reference(self):
        complete = grid()
        conflict = grid({4: (1, 5)})
        conflict[0] = (4*STEP, 5*STEP, None, 1, 5)
        for rows in (complete[:-1], [complete[1]]+complete[1:], conflict,
                     grid({480: (1, 5)}), grid(clock=lambda k: k*STEP-1)):
            with self.assertRaises(ValueError):
                visible(rows, ([0], [0]))
        for ref in (([0, 0], [4, 5]), ([0], [5, 0]), ([0, 1], [5, 5])):
            with self.assertRaises(ValueError):
                visible(complete, ref)


if __name__ == "__main__":
    unittest.main()
