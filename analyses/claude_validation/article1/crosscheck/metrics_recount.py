"""Check written by the independent reviewer of the executor: recompute L, D, C and the block bootstrap independently from raw JSONL."""
import sys, json, random, math, tempfile
from pathlib import Path
sys.dont_write_bytecode = True
ART = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ART / "tests"), str(ART / "executor"), str(ART / "analysis")]
import support, a1exec, metrics

# known pattern: number of bad slots at the start of the window, per (strategy, mode, block)
TABLE = {
    ("cached_ip", "switch"): [40, 40, 40, 40, 39],
    ("cached_ip", "static"): [0, 1, 0, 0, 2],
    ("refresh_after_failure", "switch"): [1, 2, 3, 0, 5],
    ("refresh_after_failure", "static"): [0, 1, 0, 4, 0],
    ("resolve_each_request", "switch"): [1, 1, 1, 2, 0],
    ("resolve_each_request", "static"): [0, 0, 0, 0, 1],
    ("gateway", "switch"): [2, 2, 2, 3, 1],
    ("gateway", "static"): [0, 0, 0, 0, 0],
}
fails = lambda s, m, b: TABLE[(s, m)][b - 1]

def own_bootstrap(values, reps, seed):
    """values: per-block exact numerators (ints). Returns mean numerator sum and nearest-rank bounds of the sums."""
    n = len(values)
    rng = random.Random(seed)
    sums = []
    for _ in range(reps):
        idx = [rng.randrange(n) for _ in range(n)]
        sums.append(sum(values[i] for i in idx))
    sums.sort()
    lo = sums[math.ceil(reps * 25 / 1000) - 1]      # 2.5 %  -> rank 125 of 5000
    hi = sums[math.ceil(reps * 975 / 1000) - 1]     # 97.5 % -> rank 4875 of 5000
    return lo, hi

for bad_outcome in ("connect_error", "deadline_exceeded"):
    with tempfile.TemporaryDirectory() as tmp:
        series = support.synth_series(Path(tmp), blocks=5, fails=fails, bad_outcome=bad_outcome)
        res = metrics.analyse(series)
        ver = a1exec.verify_series(series)
        # ---- my own recomputation straight from the client JSONL files ----
        man = json.loads((series / "manifest.json").read_text(encoding="utf-8"))
        nok = {}
        for row in man["assignments"]:
            rd = series / "runs" / row["run_id"]
            run = json.loads((rd / "run.json").read_text(encoding="utf-8"))
            t0 = run["t0_mono_ns"]
            for role in ("probe", "legit"):
                lines = [json.loads(l) for l in (rd / (role + ".jsonl")).read_text(encoding="utf-8").splitlines()]
                slots = [l for l in lines if l["type"] == "slot"]
                assert len(slots) == 60
                win = [s for s in slots if 10_000_000_000 <= s["scheduled_mono_ns"] - t0 < 30_000_000_000]
                assert len(win) == 40
                n = sum(s["outcome"] == "ok" for s in win)
                nok[(row["block"], row["strategy"], row["mode"], role)] = n
                got = res["runs"][row["run_id"]][role]
                assert got["n_ok"] == n and abs(got["L"] - (40 - n) / 40) < 1e-15 and got["window_slots"] == 40
        strategies = ["cached_ip", "refresh_after_failure", "resolve_each_request", "gateway"]
        Dnum = {s: [nok[(b, s, "static", "probe")] - nok[(b, s, "switch", "probe")] for b in range(1, 6)] for s in strategies}
        Cnum = [Dnum["cached_ip"][i] - Dnum["refresh_after_failure"][i] for i in range(5)]
        q = res["bootstrap"]["quantities"]
        assert [b["C"] for b in res["blocks"]["per_block_numerators"]] == Cnum
        for s in strategies:
            assert [b["D_" + s] for b in res["blocks"]["per_block_numerators"]] == Dnum[s]
            assert q["D_" + s]["sum_numerator"] == sum(Dnum[s]) and q["D_" + s]["denominator"] == 200
        lo, hi = own_bootstrap(Cnum, 5000, 2026110101)
        assert q["C"]["ci95"] == [lo / 200, hi / 200], (q["C"], lo, hi)
        assert abs(q["C"]["mean"] - sum(Cnum) / 200) < 1e-15
        # the D intervals must come from the same resampled indexes (pairing)
        for s in strategies:
            lo_s, hi_s = own_bootstrap(Dnum[s], 5000, 2026110101)
            assert q["D_" + s]["ci95"] == [lo_s / 200, hi_s / 200]
        print("bad_outcome=%s verify=%s" % (bad_outcome, ver["verdict"]))
        print("  N_ok probe by block (cached static/switch, refresh static/switch):",
              [(nok[(b, "cached_ip", "static", "probe")], nok[(b, "cached_ip", "switch", "probe")],
                nok[(b, "refresh_after_failure", "static", "probe")], nok[(b, "refresh_after_failure", "switch", "probe")]) for b in range(1, 6)])
        print("  C numerators", Cnum, "sum", sum(Cnum), "mean C = %d/200 = %.4f" % (sum(Cnum), sum(Cnum) / 200),
              "CI ranks 125/4875 -> [%d/200; %d/200] = [%.4f; %.4f]" % (lo, hi, lo / 200, hi / 200))
        print("  metrics.py C:", q["C"])
        # hand example for block 1 (connect_error case): cached D = (40-0)/40, refresh D = (40-39)/40, C = 39/40
        if bad_outcome == "connect_error":
            assert Dnum["cached_ip"][0] == 40 and Dnum["refresh_after_failure"][0] == 1 and Cnum[0] == 39
        md = metrics.to_markdown(res)
        for needle in ("L = (P − N_ok) / P", "D = L_switch − L_static", "C = D_cached_ip − D_refresh_after_failure",
                       "Недоступность прежней привязки", "Восстановление доступа", "Недостижение конечной цели"):
            assert needle in md, needle
print("rank(0.025,5000)=%d rank(0.975,5000)=%d" % (metrics.rank("0.025", 5000), metrics.rank("0.975", 5000)))
# percentile_interval uses alpha=(1-0.95)/2 as Fraction
print("percentile_interval ranks via Fraction:", metrics.rank((1 - __import__('fractions').Fraction("0.95")) / 2, 5000) if False else "see below")
vals = list(range(1, 5001))
print("percentile_interval(1..5000) =", metrics.percentile_interval(vals))
