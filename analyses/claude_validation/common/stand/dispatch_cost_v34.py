"""Cost of the version-3.4 dispatch and accept records, from two stored runs of the same scenario.

    python -X utf8 -B dispatch_cost_v34.py <run of version 3.3> <run of version 3.4> --out FILE

Both runs are controls-3500 runs of scenario_controls_v3.json (C1-C7) on one computer over 127.0.0.1.
Requests with an injected delay (fault_injected service_delay or meter_send_delay) are left out.  On the
meter's perf_counter, over the request records inside the window ('request'):
  thread_lag_ns    thread_perf_ns - scheduled_perf_ns   (start of the sending thread after its slot)
  send_lag_ns      sent_perf_ns - scheduled_perf_ns
  latency_ns       answered_perf_ns - sent_perf_ns      (does not contain the dispatch write)
for the 3.4 run also, per dispatch record of a window slot:
  dispatch_lag_ns        dispatch.perf_ns - scheduled_perf_ns
  dispatch_to_thread_ns  min(thread_perf_ns of the requests of that dispatch) - dispatch.perf_ns
                         (the record with its fsync, then the thread start)
on the service's perf_counter (3.4 run; answers without delay):
  reply_after_read_ns    replied_perf_ns - read_perf_ns of its accept record
and on the coordinator's perf_counter (3.4 run):
  block_file_ns          block_file.perf_ns - block_end.perf_ns (segments fetched, recount, file written)
For each quantity: n, minimum, quantiles 50, 90 and 99 (nearest rank) and maximum in nanoseconds; the
differences of the medians 3.4 - 3.3 of send_lag_ns, thread_lag_ns and latency_ns; SHA-256 of every
input journal.  One comparison of two runs, not an experiment: the spread between runs is not estimated.
Standard library only; nothing is measured here, the output depends only on the two runs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import evaluate_v3 as E  # noqa: E402

EVIDENCE = ("проверка программ на одном компьютере через 127.0.0.1; одно сравнение двух прогонов (не опыт)")


def stats(values: list[int]) -> dict:
    v = sorted(values)
    if not v:
        return {"n": 0}

    def q(p):
        return v[max(1, math.ceil(p / 100 * len(v))) - 1]
    return {"n": len(v), "min": v[0], "p50": q(50), "p90": q(90), "p99": q(99), "max": v[-1]}


def measure(run: Path) -> dict:
    journals, meta = E.load_dir(run)
    recs = {name: [r for r in rows if isinstance(r, dict)] for name, rows in journals.items()}
    coord = recs["coordinator.jsonl"]
    delayed = {r["request_id"] for r in coord if r["event"] == "fault_injected"
               and r.get("kind") in ("service_delay", "meter_send_delay")}
    out = {"journal_format": coord[0]["journal_format"], "thread_lag_ns": [], "send_lag_ns": [], "latency_ns": []}
    disp_lag, disp_thread, reply, block_file = [], [], [], []
    for name, rows in sorted(recs.items()):
        role = rows[0]["role"]
        if role == "meter":
            first_thread = {}
            for r in rows:
                if r["event"] in ("request", "request_outside_window") and "dispatch_seq" in r:
                    k = r["dispatch_seq"]
                    first_thread[k] = min(first_thread.get(k, r["thread_perf_ns"]), r["thread_perf_ns"])
                if r["event"] == "request" and r["request_id"] not in delayed:
                    out["thread_lag_ns"].append(r["thread_perf_ns"] - r["scheduled_perf_ns"])
                    out["send_lag_ns"].append(r["sent_perf_ns"] - r["scheduled_perf_ns"])
                    out["latency_ns"].append(r["answered_perf_ns"] - r["sent_perf_ns"])
            opens = {r["block"]: r for r in rows if r["event"] == "block_open"}
            for r in rows:
                if r["event"] == "dispatch" and r["slot"] <= opens[r["block"]]["window_slots"]:
                    if any(x in delayed for x in r["request_ids"]):
                        continue
                    disp_lag.append(r["perf_ns"] - r["scheduled_perf_ns"])
                    if r["seq"] in first_thread:
                        disp_thread.append(first_thread[r["seq"]] - r["perf_ns"])
        elif role == "service":
            acc = {r["seq"]: r for r in rows if r["event"] == "accept"}
            for r in rows:
                if r["event"] == "answer" and "accept_seq" in r and r["delay_ms"] == 0:
                    reply.append(r["replied_perf_ns"] - acc[r["accept_seq"]]["read_perf_ns"])
        elif role == "coordinator":
            ends = {r["block"]: r for r in rows if r["event"] == "block_end"}
            for r in rows:
                if r["event"] == "block_file":
                    block_file.append(r["perf_ns"] - ends[r["block"]]["perf_ns"])
    res = {"run": E._rel(run), "journal_format": out["journal_format"],
           "requests_left_out_for_injected_delays": sorted(delayed),
           "journals": [{"file": m["file"], "sha256": m["sha256"]} for m in meta]}
    for k in ("thread_lag_ns", "send_lag_ns", "latency_ns"):
        res[k] = stats(out[k])
    if out["journal_format"] == "stand-v3.4":
        res.update({"dispatch_lag_ns": stats(disp_lag), "dispatch_to_thread_ns": stats(disp_thread),
                    "service_reply_after_read_ns": stats(reply), "block_file_ns": stats(block_file)})
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("run_v33")
    ap.add_argument("run_v34")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    old, new = measure(Path(a.run_v33)), measure(Path(a.run_v34))
    if (old["journal_format"], new["journal_format"]) != ("stand-v3.3", "stand-v3.4"):
        print("REFUSED: the first run must be stand-v3.3, the second stand-v3.4", file=sys.stderr)
        return 2
    doc = {"evidence_kind": EVIDENCE, "program": "dispatch_cost_v34.py",
           "note": "одна пара прогонов на одном компьютере (Windows, 127.0.0.1); на гостях не измерено; разброс между "
                   "прогонами не оценён",
           "v33": old, "v34": new,
           "median_difference_v34_minus_v33_ns": {k: new[k]["p50"] - old[k]["p50"]
                                                  for k in ("thread_lag_ns", "send_lag_ns", "latency_ns")}}
    text = json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1) + "\n"
    if a.out:
        out = Path(a.out)
        if out.exists():
            print(f"REFUSED: output exists: {out.name}", file=sys.stderr)
            return 2
        with open(out, "x", encoding="utf-8", newline="\n") as f:
            f.write(text)
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
