"""Schedule logic with a fake clock: busy, late, no catch-up, 60 lines, 40 in the window."""
import unittest

from support import FakeClock, MS, a1exec, client

T0 = 5_000 * MS
PROTO = dict(n_slots=60, interval_ns=500 * MS, deadline_ns=800 * MS, late_tol_ns=50 * MS,
             horizon_ns=30_000 * MS)


def run(phase_ms=0, durations=None, lateness=None, **override):
    """durations: slot -> action duration in ns (default 10 ms)."""
    clock = FakeClock(T0 - 1000 * MS)
    params = dict(PROTO, **override)
    phase = int(phase_ms * MS)
    for slot, late in (lateness or {}).items():
        clock.lateness[T0 + phase + slot * params["interval_ns"]] = late
    out, calls = [], []

    def perform(k, scheduled, deadline):
        calls.append((k, scheduled, deadline, clock()))
        start = clock()
        clock.advance((durations or {}).get(k, 10 * MS))
        return {"start_mono_ns": start, "end_mono_ns": clock(), "outcome": "ok", "http_attempted": True}

    client.run_schedule(clock=clock, sleep_until=clock.sleep_until, perform=perform, emit=out.append,
                        t0_ns=T0, phase_ns=phase, **params)
    return out, calls, clock


class ScheduleTest(unittest.TestCase):
    def test_all_slots_on_the_grid(self):
        out, calls, clock = run(phase_ms=123.456)
        self.assertEqual(len(out), 60)
        self.assertEqual([r["slot"] for r in out], list(range(60)))
        for k, rec in enumerate(out):
            self.assertEqual(rec["scheduled_mono_ns"], T0 + 123_456_000 + k * 500 * MS)
            self.assertTrue(rec["admitted"])
        self.assertEqual(len(calls), 60)
        # The deadline handed to the action is counted from the PLANNED slot time.
        self.assertTrue(all(d == s + 800 * MS for _, s, d, _ in calls))

    def test_busy_slot_is_skipped_without_action_and_grid_does_not_shift(self):
        out, calls, _ = run(durations={5: 600 * MS})
        self.assertEqual(out[6]["outcome"], "skipped_busy")
        self.assertFalse(out[6]["admitted"])
        self.assertFalse(out[6]["http_attempted"])
        self.assertIsNone(out[6]["start_mono_ns"])
        self.assertEqual(out[6]["busy_until_mono_ns"], out[5]["end_mono_ns"])
        self.assertNotIn(6, [c[0] for c in calls])
        self.assertEqual(len(calls), 59)                      # nothing is caught up
        self.assertTrue(out[7]["admitted"])
        self.assertEqual(calls[6][3], T0 + 7 * 500 * MS)      # slot 7 starts at its own planned time
        self.assertEqual(len(out), 60)

    def test_action_that_overruns_two_slots(self):
        out, calls, _ = run(durations={10: 1100 * MS})
        self.assertEqual([out[i]["outcome"] for i in (11, 12)], ["skipped_busy", "skipped_busy"])
        self.assertTrue(out[13]["admitted"])
        self.assertEqual(len(calls), 58)

    def test_action_ending_exactly_at_next_slot_is_not_busy(self):
        out, _, _ = run(durations={3: 500 * MS})
        self.assertTrue(out[4]["admitted"])

    def test_late_dispatch_is_skipped_and_boundary_is_admitted(self):
        out, calls, _ = run(lateness={8: 50 * MS + 1, 9: 50 * MS})
        self.assertEqual(out[8]["outcome"], "skipped_late")
        self.assertEqual(out[8]["detail"], "dispatcher_late")
        self.assertFalse(out[8]["http_attempted"])
        self.assertTrue(out[9]["admitted"])                   # exactly at the tolerance: admitted
        self.assertEqual(len(calls), 59)
        self.assertEqual(out[9]["scheduled_mono_ns"], T0 + 9 * 500 * MS)

    def test_no_admission_after_horizon(self):
        # Last slot planned at 29.99 s; the dispatcher wakes 20 ms late, after 30 s.
        out, calls, _ = run(phase_ms=490, lateness={59: 20 * MS})
        self.assertEqual(out[59]["outcome"], "skipped_late")
        self.assertEqual(out[59]["detail"], "after_horizon")
        self.assertEqual(len(calls), 59)

    def test_forty_slots_in_window_for_any_phase(self):
        timing = a1exec.load_frozen()["timing"]
        for phase_us in (0, 1, 123456, 250000, 499999):
            out, _, _ = run(phase_ms=phase_us / 1000)
            inside = [r for r in out if 10_000 * MS <= r["scheduled_offset_ns"] < 30_000 * MS]
            self.assertEqual(len(out), 60)
            self.assertEqual(len(inside), 40, phase_us)
            self.assertEqual([r["slot"] for r in inside], list(range(20, 60)))
            self.assertEqual(a1exec.window_slots(phase_us * 1000, timing), 40)

    def test_slots_outside_horizon_are_refused(self):
        with self.assertRaises(ValueError):
            run(phase_ms=500)                                  # slot 59 would be planned at 30.0 s

    def test_every_slot_gives_exactly_one_record_even_when_everything_fails(self):
        out, calls, _ = run(durations={k: 800 * MS for k in range(60)})
        self.assertEqual(len(out), 60)
        self.assertEqual(sum(r["outcome"] == "skipped_busy" for r in out), 30)
        self.assertEqual(len(calls), 30)


if __name__ == "__main__":
    unittest.main()
