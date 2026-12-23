"""Recount the Article 1 switching runs. No network access or file extraction."""
from itertools import groupby
from statistics import median_low
from hashlib import sha256
from io import BytesIO
import json
import subprocess
from zipfile import ZipFile

from verify_article1_v2_73 import METHODS, PIN, SOURCE, check


def measure(z, row, role):
    path = "main/runs/" + row["run_id"] + "/"

    def read(name):
        return [json.loads(line) for line in z.read(path + name + ".jsonl").splitlines()]

    slots = sorted((s for s in read(role) if s["type"] == "slot"), key=lambda s: s["slot"])
    check([s["slot"] for s in slots] == list(range(60)))
    check(all(s["run_id"] == row["run_id"] and s["role"] == role for s in slots))
    window = [s for s in slots if 10**10 <= s["scheduled_offset_ns"] < 3 * 10**10]
    check(window == slots[20:])
    ok = [s for s in window if s["outcome"] == "ok"]
    check(all(s["http_attempted"] for s in ok))
    attempts = sum(bool(s["http_attempted"]) for s in window)
    streak = max((len(list(group)) for lost, group in
                  groupby(window, key=lambda s: s["outcome"] != "ok") if lost), default=0)
    durations = [s["end_mono_ns"] - s["start_mono_ns"] for s in ok]
    check(all(d >= 0 for d in durations))
    resolutions = []
    if role == "probe":
        records = read("probe_resolver")
        check(all(s["type"] in ("resolution", "late_completion") for s in records))
        log = [s for s in records if s["type"] == "resolution"]
        check(all((s["slot"] is None) == (s["purpose"] == "setup") for s in log))
        resolutions = [s for s in log if s["slot"] is not None]
        check(sorted(s["slot"] for s in resolutions) ==
              [s["slot"] for s in slots if s["resolved_this_action"]])
    return dict(loss=40-len(ok), attempted=attempts, failures=attempts-len(ok),
                longest=streak, dns=len(resolutions), dns40=sum(s["slot"] >= 20 for s in resolutions),
                ns=durations, block=row["block"])


def report(z):
    plan = json.loads(z.read("main/plan.json"))
    check(len(plan) == len({row["run_id"] for row in plan}) == 240)
    check({(r["strategy"], r["mode"], r["block"]) for r in plan} ==
          {(m, x, b) for m in METHODS for x in ("static", "switch") for b in range(1, 31)})
    print("strategy role missed failed/attempted DNS60 DNS40 longest affected_runs "
          "eligible_runs p50_ns served_over_100ms")
    for method in METHODS:
        for role in ("probe", "legit"):
            runs = [measure(z, r, role) for r in plan if r["mode"] == "switch" and r["strategy"] == method]
            check(sorted(r["block"] for r in runs) == list(range(1, 31)))
            totals = {k: sum(r[k] for r in runs) for k in ("loss", "failures", "attempted", "dns", "dns40")}
            eligible = [r["ns"] for r in runs if r["ns"]]
            # Nearest-rank p50, including for even sample sizes.
            p50 = median_low([median_low(d) for d in eligible]) if eligible else "-"
            print(method, role, totals["loss"], f'{totals["failures"]}/{totals["attempted"]}',
                  totals["dns"] if role == "probe" else "-",
                  totals["dns40"] if role == "probe" else "-",
                  max(r["longest"] for r in runs), sum(r["loss"] > 0 for r in runs),
                  len(eligible), p50, sum(t > 100_000_000 for d in eligible for t in d))


if __name__ == "__main__":
    raw = subprocess.check_output(["git", "show", SOURCE])
    check(sha256(raw).hexdigest() == PIN)
    with ZipFile(BytesIO(raw)) as archive:
        report(archive)
