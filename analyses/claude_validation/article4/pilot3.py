"""Third pilot of the closed loop: routine tasks lost while the background norm held.

Evidence kind: recomputation of old logs (A/closed_loop/reservation/observed).
Own reader: no module of the closed-loop code is imported.

Per episode (800 assigned):
  policy, routine or additional task  - truth.jsonl (the schedule of the source node);
  applied action                      - service.jsonl, kind "apply";
  four background requests            - service.jsonl, kind "step": status and total time;
  forecast of the pilot               - latency of "prepare" plus 10 ms;
  task completed                      - recipient.sqlite: three stored fragments for the box.
Strict background norm: no failed background request and every successful one <= 100 ms.

    python -B pilot3.py
"""
import json
import sqlite3
import sys
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path

HERE = Path(__file__).resolve().parent
OBSERVED = HERE.parents[1] / "article_chain_20261221" / "closed_loop" / "reservation" / "observed"
MS = 1_000_000
LIMIT_NS = 100 * MS
MARGIN_NS = 10 * MS


def read_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def episodes(observed=OBSERVED):
    truth = [r for r in read_jsonl(observed / "truth.jsonl") if "identity" in r]
    steps, prepared, applied = defaultdict(dict), {}, {}
    for msg in read_jsonl(observed / "service.jsonl"):
        op = msg["identity"]["operation"]
        if msg["kind"] == "prepare":
            prepared[op] = msg["answer"]["latency"]
        elif msg["kind"] == "apply":
            applied[op] = msg["answer"]["applied"]
        elif msg["kind"] == "step":
            row = msg["answer"]["row"]
            if row["slot"] in steps[op]:
                raise ValueError("duplicate background slot")
            steps[op][row["slot"]] = row["work"]
    uri = (observed / "recipient.sqlite").resolve().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        fragments = dict(db.execute(
            "SELECT box, COUNT(fragment) FROM receipts GROUP BY box").fetchall())
        boxes = {op: box for op, box in db.execute("SELECT operation, box FROM reservations")}
    out = []
    for ref in truth:
        op = ref["identity"]["operation"]
        work = steps[op]
        if set(work) != {1, 2, 3, 4} or boxes[op] != ref["job"]["target"]:
            raise ValueError("incomplete episode " + op)
        good = [w["total"] for w in work.values() if w["status"] == 200]
        errors = 4 - len(good)
        peak = max(good) if good else None
        out.append(dict(
            policy=ref["policy"], case=ref["case"], block=ref["block"], extra=ref["extra"],
            action=applied[op], errors=errors, peak_ns=peak, baseline_ns=prepared[op],
            completed=fragments.get(ref["job"]["target"], 0) == 3,
            norm_ok=errors == 0 and peak is not None and peak <= LIMIT_NS,
            forecast_exceeded=peak is not None and peak > prepared[op] + MARGIN_NS))
    return out


def summary(rows):
    by_policy = defaultdict(Counter)
    by_case = defaultdict(Counter)
    for r in rows:
        c = by_policy[r["policy"]]
        c["assigned"] += 1
        c["changed"] += r["action"] != "a0"
        c["background_errors"] += r["errors"]
        c["forecast_exceeded"] += r["forecast_exceeded"]
        c["norm_broken"] += not r["norm_ok"]
        if not r["extra"]:
            c["routine_assigned"] += 1
            c["routine_norm_ok"] += r["norm_ok"]
            c["routine_lost"] += not r["completed"]
            c["routine_lost_norm_ok"] += r["norm_ok"] and not r["completed"]
            c["routine_lost_norm_broken"] += (not r["norm_ok"]) and not r["completed"]
            c["routine_lost_changed"] += r["action"] != "a0" and not r["completed"]
            c["routine_changed"] += r["action"] != "a0"
            c["routine_lost_kept"] += r["action"] == "a0" and not r["completed"]
            k = by_case[r["case"]]
            k["routine_assigned"] += 1
            k["routine_lost"] += not r["completed"]
            k["routine_changed"] += r["action"] != "a0"
            k["routine_lost_changed"] += r["action"] != "a0" and not r["completed"]
    total = Counter()
    for c in by_policy.values():
        total.update(c)
    # How wide the pilot forecast is: the bound is "prepare latency + 10 ms"; a constant of 10 ms is compared.
    peaks = [r["peak_ns"] for r in rows if r["peak_ns"] is not None]
    bounds = [r["baseline_ns"] + MARGIN_NS for r in rows]
    width = dict(episodes_with_successful_background_request=len(peaks),
                 largest_observed_ms=round(max(peaks) / MS, 3), smallest_bound_ms=round(min(bounds) / MS, 3),
                 observed_over_constant_10ms=sum(p > MARGIN_NS for p in peaks),
                 observed_over_bound=sum(r["forecast_exceeded"] for r in rows))
    return dict(episodes=len(rows), total=dict(total), forecast_width=width,
                by_policy={k: dict(v) for k, v in sorted(by_policy.items())},
                routine_by_case={k: dict(v) for k, v in sorted(by_case.items())})


if __name__ == "__main__":
    json.dump(summary(episodes()), sys.stdout, indent=2, sort_keys=True)
    print()
