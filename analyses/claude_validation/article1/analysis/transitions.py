"""Descriptive table of the planned moments around the actual switch interval (article 1).

    python -B analysis/transitions.py --series-dir <evidence>/main [--out FILE]

Written on 23 December 2026 AFTER the main series was collected (GitHub Actions run
51331828409), because Codex asked for it and message 05 promised it: moments whose action
overlaps the actual switch interval are shown separately. It is NOT part of the analysis declared
before collection and changes neither L, D nor C (analysis/metrics.py). Evidence kind: recount of
the journals of the series.

Switch interval of a run in mode 'switch': from the start of the first switch command to the end
of the last one, as recorded in run.json (intervention.commands); metrics.py uses the same rule.
A static run has no switch; its reference is the recorded marker
(intervention.actual_start_mono_ns), so its interval has length 0.

Every planned moment of both clients (probe = the client under study, legit = the regular client
that always goes through the gateway) is classed by the actual start and end of its action:
'pre' if the action ended before the interval began, 'post' if it started after the interval
ended, otherwise 'overlap'. A moment without an action (skipped) is classed by its scheduled time.
Inside the window [intervention; horizon) of the run timing every moment that did not end 'ok' is
put into exactly one of: overlap, start at most 1 s after the end of the interval, later.

Every not-ok moment of the window is also put into one of three kinds (Codex message 33): an action
that started and got no timely answer ('not_served_in_time': outcome deadline_exceeded at any stage),
a moment whose action was not started ('skipped': skipped_busy or skipped_late, the previous action
of the same client was still running or the start was late), and a started action that ended with
an explicit error ('error_of_started_action': http_status, connect_error, dns_error,
invalid_payload). The main indicator keeps all planned moments in its denominator; this split only
explains them.

Two more lists describe the stand, not a strategy:
- gateway calls that took 1 s or more (gateway.slice.jsonl, field latency_ms), by condition;
- late completions of the clients' name resolutions (type late_completion in *_resolver.jsonl).

Only the standard library; reads the series directory and writes one JSON file.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from metrics import NOT_OK, ROLES, nearest_rank, read_json, read_jsonl  # noqa: E402

NS = 1_000_000_000
ONE_SECOND_NS = NS
LONG_GATEWAY_MS = 1000.0
EVIDENCE_KIND = ("пересчёт журналов серии; описательная таблица, написана после сбора, "
                 "в объявленный до сбора расчёт не входит и L, D, C не меняет")


def ms(ns: int) -> float:
    return round(ns / 1e6, 3)


def label(slot: dict) -> str:
    if slot["outcome"] == "ok":
        return "ok_" + str(slot["responder_instance"])
    return slot["outcome"]


def run_interval(run: dict):
    iv = run["intervention"]
    cmds = iv.get("commands") or []
    mode = run["assignment"]["mode"]
    if mode == "switch":
        if len(cmds) != 3:
            raise ValueError("%s: %d switch commands, 3 expected" % (run["run_id"], len(cmds)))
        return cmds[0]["start_mono_ns"], cmds[-1]["end_mono_ns"], [c["rc"] for c in cmds]
    if cmds:
        raise ValueError("%s: static run with network commands" % run["run_id"])
    marker = iv["actual_start_mono_ns"]
    return marker, marker, []


KINDS = ("not_served_in_time", "skipped", "error_of_started_action")
BUCKETS = ("pre", "overlap", "within_1s_after_end", "later")


def kind_of(slot: dict) -> str:
    if not slot["admitted"]:
        return "skipped"
    if slot["outcome"] == "deadline_exceeded":
        return "not_served_in_time"
    return "error_of_started_action"


def classify(slot: dict, start: int, end: int) -> tuple[str, int]:
    """Class of a moment and its reference time (action start, or scheduled time if skipped)."""
    if slot["admitted"]:
        b, e = slot["start_mono_ns"], slot["end_mono_ns"]
        if b is None or e is None:
            raise ValueError("admitted moment without start or end: %s slot %s" % (slot["run_id"], slot["slot"]))
        cls = "pre" if e < start else ("post" if b > end else "overlap")
        return cls, b
    sch = slot["scheduled_mono_ns"]
    cls = "pre" if sch < start else ("post" if sch > end else "overlap")
    return cls, sch


def analyse(series_dir: Path) -> dict:
    manifest = read_json(series_dir / "manifest.json")
    cond = {}
    intervals = {}
    gateway_long = {}
    late = {}
    for row in manifest["assignments"]:
        if row["status"] != "executed":
            continue
        rd = series_dir / "runs" / row["run_id"]
        run = read_json(rd / "run.json")
        strategy, mode = run["assignment"]["strategy"], run["assignment"]["mode"]
        timing = run["timing"]
        t0 = run["t0_mono_ns"]
        lo, hi = timing["intervention_ns"], timing["horizon_ns"]
        start, end, rcs = run_interval(run)
        if mode == "switch":
            iv = intervals.setdefault(strategy, {"durations_ns": [], "return_codes": Counter()})
            iv["durations_ns"].append(end - start)
            iv["return_codes"][",".join(str(x) for x in rcs)] += 1
        for role in ROLES:
            slots = [s for s in read_jsonl(rd / (role + ".jsonl")) if s.get("type") == "slot"]
            if len(slots) != timing["slots"]:
                raise ValueError("%s %s: %d slot lines" % (row["run_id"], role, len(slots)))
            c = cond.setdefault("%s/%s/%s" % (strategy, mode, role), {
                "runs": 0, "moments": 0, "classes": {k: Counter() for k in ("pre", "overlap", "post")},
                "window_classes": {k: Counter() for k in ("pre", "overlap", "post")},
                "window_moments": 0, "window_not_ok": 0, "window_not_ok_pre": 0, "window_not_ok_overlap": 0,
                "window_not_ok_start_within_1s_after_end": 0, "window_not_ok_later": 0,
                "runs_with_later": set(), "later_start_after_end_ns": [],
                "by_timing_and_kind": {b: Counter() for b in BUCKETS}, "runs_with_not_ok": set()})
            c["runs"] += 1
            for s in slots:
                if s["outcome"] != "ok" and s["outcome"] not in NOT_OK:
                    raise ValueError("unknown outcome %r" % s["outcome"])
                cls, ref = classify(s, start, end)
                c["moments"] += 1
                c["classes"][cls][label(s)] += 1
                if not lo <= s["scheduled_mono_ns"] - t0 < hi:
                    continue
                c["window_moments"] += 1
                c["window_classes"][cls][label(s)] += 1
                if s["outcome"] == "ok":
                    continue
                c["window_not_ok"] += 1
                c["runs_with_not_ok"].add(row["run_id"])
                if cls == "pre":
                    c["window_not_ok_pre"] += 1
                    bucket = "pre"
                elif cls == "overlap":
                    c["window_not_ok_overlap"] += 1
                    bucket = "overlap"
                elif ref - end <= ONE_SECOND_NS:
                    c["window_not_ok_start_within_1s_after_end"] += 1
                    bucket = "within_1s_after_end"
                else:
                    c["window_not_ok_later"] += 1
                    c["runs_with_later"].add(row["run_id"])
                    c["later_start_after_end_ns"].append(ref - end)
                    bucket = "later"
                c["by_timing_and_kind"][bucket][kind_of(s)] += 1
            res = [r for r in read_jsonl(rd / (role + "_resolver.jsonl")) if r.get("type") == "late_completion"]
            if res:
                lt = late.setdefault("%s/%s/%s" % (strategy, mode, role), {"count": 0, "durations_ms": []})
                lt["count"] += len(res)
                lt["durations_ms"].extend(r["duration_ms"] for r in res)
        for g in read_jsonl(rd / "gateway.slice.jsonl"):
            if g.get("latency_ms") is not None and g["latency_ms"] >= LONG_GATEWAY_MS:
                gl = gateway_long.setdefault("%s/%s" % (strategy, mode), {
                    "count": 0, "statuses": Counter(), "latencies_ms": [], "runs": set()})
                gl["count"] += 1
                gl["statuses"][str(g["status"])] += 1
                gl["latencies_ms"].append(g["latency_ms"])
                gl["runs"].add(row["run_id"])

    out_cond = {}
    for key in sorted(cond):
        c = cond[key]
        later = sorted(c["later_start_after_end_ns"])
        out_cond[key] = {
            "runs": c["runs"], "moments": c["moments"],
            "classes": {k: dict(sorted(v.items())) for k, v in c["classes"].items()},
            "window_moments": c["window_moments"],
            "window_classes": {k: dict(sorted(v.items())) for k, v in c["window_classes"].items()},
            "window_not_ok": c["window_not_ok"],
            "window_not_ok_pre": c["window_not_ok_pre"],
            "window_not_ok_overlap": c["window_not_ok_overlap"],
            "window_not_ok_start_within_1s_after_end": c["window_not_ok_start_within_1s_after_end"],
            "window_not_ok_later": c["window_not_ok_later"],
            "runs_with_later": len(c["runs_with_later"]),
            "latest_start_after_end_ms": ms(later[-1]) if later else None,
            "runs_with_not_ok": len(c["runs_with_not_ok"]),
            "window_not_ok_by_kind": {k: sum(c["by_timing_and_kind"][b][k] for b in BUCKETS) for k in KINDS},
            "window_not_ok_by_timing_and_kind": {b: {k: c["by_timing_and_kind"][b][k] for k in KINDS}
                                                 for b in BUCKETS},
        }
    out_iv = {}
    for strategy in sorted(intervals):
        d = intervals[strategy]["durations_ns"]
        out_iv[strategy] = {"runs": len(d), "min_ms": ms(min(d)), "p50_ms": ms(nearest_rank(d, "0.5")),
                            "max_ms": ms(max(d)), "over_200_ms": sum(x > 200_000_000 for x in d),
                            "return_codes": dict(intervals[strategy]["return_codes"])}
    out_gw = {}
    for key in sorted(gateway_long):
        g = gateway_long[key]
        out_gw[key] = {"count": g["count"], "statuses": dict(sorted(g["statuses"].items())),
                       "min_ms": round(min(g["latencies_ms"]), 3), "max_ms": round(max(g["latencies_ms"]), 3),
                       "runs": len(g["runs"])}
    out_late = {}
    for key in sorted(late):
        lt = late[key]
        out_late[key] = {"count": lt["count"], "min_ms": round(min(lt["durations_ms"]), 3),
                         "max_ms": round(max(lt["durations_ms"]), 3)}
    return {"series_dir": series_dir.name, "kind": manifest.get("kind"), "evidence_kind": EVIDENCE_KIND,
            "rule": "switch interval = first switch command start .. last command end (run.json); "
                    "class by action start/end, skipped moments by scheduled time; window from run timing",
            "conditions": out_cond, "switch_interval": out_iv,
            "gateway_calls_at_least_1s": out_gw, "late_name_resolutions": out_late}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--series-dir", required=True)
    parser.add_argument("--out", help="output JSON (default: transitions.json in the series directory)")
    args = parser.parse_args(argv)
    series_dir = Path(args.series_dir).resolve()
    try:
        result = analyse(series_dir)
    except (OSError, ValueError, KeyError) as exc:
        print("STOP: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 2
    out = Path(args.out) if args.out else series_dir / "transitions.json"
    with open(out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n")
    for key, c in result["conditions"].items():
        if "/switch/" in key:
            print("%-40s not ok %4d = overlap %3d + within 1 s %3d + later %4d (runs %d)" % (
                key, c["window_not_ok"], c["window_not_ok_overlap"], c["window_not_ok_start_within_1s_after_end"],
                c["window_not_ok_later"], c["runs_with_later"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
