"""Check written by the independent reviewer of the executor: schedule grid for every phase of the frozen plan, independent simulation."""
import sys, json
from pathlib import Path
sys.dont_write_bytecode = True
ART = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ART / "tests"), str(ART / "executor"), str(ART / "analysis")]
import support, a1exec, client
from decimal import Decimal

frozen = a1exec.load_frozen()
T = frozen["timing"]
plan = frozen["plan"]
print("plan rows", len(plan), "blocks", len({r["block"] for r in plan}))
# order check: run_order 1..240, 8 conditions per block, both phases identical inside block
assert [r["run_order"] for r in plan] == list(range(1, 241))
phases = set()
for b in range(1, 31):
    rows = [r for r in plan if r["block"] == b]
    assert len(rows) == 8 and len({(r["strategy"], r["mode"]) for r in rows}) == 8
    assert len({r["probe_phase_s"] for r in rows}) == 1 and len({r["legitimate_phase_s"] for r in rows}) == 1
    phases.add(rows[0]["probe_phase_s"]); phases.add(rows[0]["legitimate_phase_s"])
print("distinct phases", len(phases), "min", min(phases), "max", max(phases))

NS = 10**9
def simulate(phase_s, dur_fn, late_fn=lambda k: 0, t0=7_000_000_123):
    """Run client.run_schedule with a fake clock; return records."""
    clk = support.FakeClock(start=t0 - 3 * NS)
    recs = []
    phase_ns = client.s_to_ns(format(Decimal(str(phase_s)), "f"))
    for k in range(60):
        clk.lateness[t0 + phase_ns + k * T["interval_ns"]] = late_fn(k)
    def perform(k, scheduled, deadline):
        start = clk()
        clk.advance(dur_fn(k))
        # Strict deadline (changed 2026-12-23 after Codex message 16, item 1): an action ending at the deadline is late.
        return {"start_mono_ns": start, "end_mono_ns": clk(), "outcome": "ok" if clk() < deadline else "deadline_exceeded"}
    client.run_schedule(clock=clk, sleep_until=clk.sleep_until, perform=perform, emit=recs.append,
                        t0_ns=t0, phase_ns=phase_ns, n_slots=60, interval_ns=T["interval_ns"],
                        deadline_ns=T["deadline_ns"], late_tol_ns=T["late_tolerance_ns"], horizon_ns=T["horizon_ns"])
    return recs, phase_ns, t0

def independent(phase_ns, t0, dur_fn, late_fn):
    """My own model of the protocol sentence, written without looking at run_schedule.
    The dispatcher is one thread: it is at time `now`; lateness applies only when it actually sleeps."""
    out = []
    free_at = None           # end of the previous admitted action
    now = t0 - 3 * NS
    for k in range(60):
        sched = t0 + phase_ns + k * 500_000_000
        if now < sched:
            now = sched + late_fn(k)
        if free_at is not None and free_at > sched:
            out.append("skipped_busy"); continue
        if now - t0 >= 30 * NS or now - sched > 50_000_000:
            out.append("skipped_late"); continue
        now = now + dur_fn(k)
        out.append("ok" if now < sched + 800_000_000 else "deadline_exceeded")
        free_at = now
    return out

import random
rng = random.Random(1)
cases = 0
for phase in sorted(phases):
    for name, dur_fn, late_fn in (
        ("fast", lambda k: 2_000_000, lambda k: 0),
        ("all800", lambda k: 800_000_000, lambda k: 0),
        ("exact500", lambda k: 500_000_000, lambda k: 0),
        ("501", lambda k: 500_000_001, lambda k: 0),
        ("late50", lambda k: 1_000_000, lambda k: 50_000_000),
        ("late50+1", lambda k: 1_000_000, lambda k: 50_000_001),
    ):
        recs, phase_ns, t0 = simulate(phase, dur_fn, late_fn)
        assert len(recs) == 60
        offs = [r["scheduled_mono_ns"] - t0 for r in recs]
        assert offs == [phase_ns + k * 500_000_000 for k in range(60)], "grid shifted"
        assert sum(10 * NS <= o < 30 * NS for o in offs) == 40
        assert [r["deadline_mono_ns"] - r["scheduled_mono_ns"] for r in recs] == [800_000_000] * 60
        got = [r["outcome"] for r in recs]
        exp = independent(phase_ns, t0, dur_fn, late_fn)
        assert got == exp, (phase, name, got, exp)
        cases += 1
    # random durations and lateness
    for trial in range(20):
        durs = [rng.choice([1_000_000, 300_000_000, 499_999_999, 500_000_000, 650_000_000, 800_000_000, 800_000_001, 1_100_000_000]) for _ in range(60)]
        lates = [rng.choice([0, 0, 0, 10_000, 49_999_999, 50_000_000, 50_000_001, 200_000_000]) for _ in range(60)]
        recs, phase_ns, t0 = simulate(phase, lambda k: durs[k], lambda k: lates[k])
        got = [r["outcome"] for r in recs]
        exp = independent(phase_ns, t0, lambda k: durs[k], lambda k: lates[k])
        if got != exp:
            d = [(k, got[k], exp[k], durs[k], lates[k], durs[k-1], lates[k-1]) for k in range(60) if got[k] != exp[k]][:3]
            raise AssertionError((phase, trial, d))
        assert [r["scheduled_mono_ns"] - t0 for r in recs] == [phase_ns + k * 500_000_000 for k in range(60)]
        cases += 1
print("schedule cases compared with independent model:", cases, "all equal")
# counts for the summary
recs, _, _ = simulate(max(phases), lambda k: 800_000_000)
print("all-0.8s actions: admitted", sum(r["admitted"] for r in recs), "busy", sum(r["outcome"] == "skipped_busy" for r in recs))
# last slot with the largest plan phase and a late dispatcher beyond the horizon
big = max(phases)
recs, phase_ns, t0 = simulate(big, lambda k: 1_000_000, lambda k: (30 * NS - (phase_ns_ := client.s_to_ns(format(Decimal(str(big)), "f"))) - 59 * 500_000_000) if k == 59 else 0)
print("max plan phase", big, "last slot offset ns", phase_ns + 59 * 500_000_000, "outcome when woken exactly at horizon:", recs[59]["outcome"], recs[59]["detail"])
