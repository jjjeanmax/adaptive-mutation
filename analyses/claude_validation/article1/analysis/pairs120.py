"""Strict table of the 120 pairs of the main series of article 1, both clients (Codex message 42).

    python -B analysis/pairs120.py --series-dir <evidence>/main [--out FILE]

Written on 24 December 2026 AFTER the main series was collected (GitHub Actions run
51331828409), because Codex asked for it in message 42. Evidence kind: recount of the journals of
the series. It is not part of the analysis declared before collection and changes neither L, D
nor C (analysis/metrics.py). The duration from the END of the first failed action (T_e) is new
and computed after collection; the other definitions are those of the frozen programs
(executor/client.py and analysis/metrics.py are byte-identical to the source snapshot of the run).

Definitions (message 11 to Codex):
D1 Clock. Every time is time.monotonic_ns() of the kernel of the GitHub Actions machine that ran
   the executor and both client containers (clock check before the series: 21.2 and 21.0
   microseconds). t0 = run.json t0_mono_ns; offsets are counted from t0.
D2 Planned moments. Moment k of a client is s_k = t0 + phase + k*0.5 s, k = 0..59; each client has
   its own phase in [0; 0.5) s, fixed per block and shared by the eight runs of the block. Window
   W = {k : 10 s <= s_k - t0 < 30 s}, 40 moments (k = 20..59), by planned time, not by actual start.
D3 Admission (client.py run_schedule), checked in this order when the dispatcher reaches moment k:
   skipped_busy if the last ADMITTED action ended strictly after s_k (prev_end > s_k; equality
   admits the moment); then skipped_late if the horizon has passed; then skipped_late if the
   dispatcher woke more than 50 ms after s_k (exactly 50 ms is admitted). A skipped moment has no
   start and no end.
D4 Success (client.py). y_k = 1 when the client's own record says ok: HTTP 200, a complete body
   (Content-Length, or to the end of the stream) of parseable JSON from instance A or B with that
   instance's own marker (through the gateway: the gateway envelope with the same check of its
   backend answer), and end_k < s_k + 0.8 s by the client's clock after parsing; an answer read
   exactly at the deadline is late. Which instance ought to answer is not part of y_k (verify
   checks it). Service and gateway logs are not a source of success.
D5 L = (40 - sum of y_k over W)/40 per client and run; D = L_switch - L_static per (block, access
   strategy), for the client under study (probe) and for the regular client (legit) separately;
   the regular client is grouped by the strategy of the client under study.
D6 Switch interval: a = launch of the first docker CLI command, b = return of the third
   (run.json intervention.commands: disconnect A, disconnect B, connect B with alias target); these
   are process times on the host, not the moments the network actually changed. A static run has
   no switch: a = b = the marker, i.e. the executor's clock when it woke at t0 + 10 s
   (intervention.actual_start_mono_ns).
D7 First failure (metrics.py): the moment with the SMALLEST NUMBER k among all 60 with y_k = 0 and
   moment_k >= a, where moment_k is the end of an admitted action or s_k of a skipped moment (not
   the moment with the earliest moment_k: an admitted moment 20 ends after the planned time of a
   skipped moment 21). f = start of that action, or s_k if it was skipped; e = end of that action,
   undefined if skipped.
D8 Recovery: r = end of the first successful action at a moment with a larger number. Status
   no_disruption (no first failure), recovered (r exists) or censored (no success after the first
   failure among the 60 moments). T_b = r - b, T_f = r - f, T_e = r - e (only when the first
   failure is an admitted action). Censored runs get lower bounds from the conventional end of
   observation t0 + 30 s: (t0 + 30 s) - b, - f and - e (admitted actions may end up to
   t0 + 30.8 s; a success after t0 + 30 s would count as a recovery).
D9 Groups: per strategy, client and mode the number of runs, no_disruption / recovered /
   censored, and among recovered and censored runs the kind of the first failure (admitted action
   by outcome, skipped_busy, skipped_late). Denominators: T_b and T_f - recovered runs; T_e -
   recovered runs whose first failure is an admitted action.

Only the standard library; reads the series directory and writes one JSON file.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from metrics import ROLES, nearest_rank, read_json, read_jsonl  # noqa: E402

EVIDENCE_KIND = ("пересчёт журналов серии; таблица 120 пар по сообщению 42, написана после сбора, "
                 "в объявленный до сбора расчёт не входит и L, D, C не меняет; T_e — новая величина")
STATUSES = ("no_disruption", "recovered", "censored")
FIRST_KINDS = ("admitted", "skipped_busy", "skipped_late")


def ms(ns):
    return None if ns is None else round(ns / 1e6, 6)


def interval(run: dict):
    iv = run["intervention"]
    cmds = iv.get("commands") or []
    if run["assignment"]["mode"] == "switch":
        if len(cmds) != 3:
            raise ValueError("%s: %d switch commands, 3 expected" % (run["run_id"], len(cmds)))
        return cmds[0]["start_mono_ns"], cmds[-1]["end_mono_ns"]
    if cmds:
        raise ValueError("%s: static run with network commands" % run["run_id"])
    return iv["actual_start_mono_ns"], iv["actual_start_mono_ns"]


def stream(slots: list, t0: int, timing: dict, a: int, b: int) -> dict:
    """One client in one run: window, rule checks, first failure and recovery (D2-D8)."""
    lo, hi, dl = timing["intervention_ns"], timing["horizon_ns"], timing["deadline_ns"]
    if len(slots) != timing["slots"] or [s["slot"] for s in slots] != list(range(timing["slots"])):
        raise ValueError("expected slot records 0..%d" % (timing["slots"] - 1))
    window = [s for s in slots if lo <= s["scheduled_mono_ns"] - t0 < hi]
    if len(window) != timing["post_slots"]:
        raise ValueError("%d moments in the window" % len(window))
    checks = Counter()
    prev_end = None
    for s in slots:
        sch = s["scheduled_mono_ns"]
        if s["deadline_mono_ns"] != sch + dl:
            checks["deadline_field_differs"] += 1
        if s["admitted"]:
            if prev_end is not None and prev_end > sch:
                checks["admitted_while_busy"] += 1
            if prev_end is not None and prev_end == sch:
                checks["tie_prev_end_equals_planned"] += 1
            if s["outcome"] == "ok" and not s["end_mono_ns"] < sch + dl:
                checks["ok_not_before_deadline"] += 1
            if s["end_mono_ns"] == sch + dl:
                checks["tie_end_equals_deadline"] += 1
            prev_end = s["end_mono_ns"]
        else:
            if s["outcome"] == "skipped_busy" and not (prev_end is not None and prev_end > sch):
                checks["busy_without_outstanding_action"] += 1
            if s["outcome"] == "skipped_late":
                checks["skipped_late"] += 1
            if s["outcome"] not in ("skipped_busy", "skipped_late"):
                checks["skipped_with_other_outcome"] += 1
    n_ok = sum(s["outcome"] == "ok" for s in window)

    def moment(s):
        return s["end_mono_ns"] if s["admitted"] else s["scheduled_mono_ns"]

    first = next((i for i, s in enumerate(slots) if s["outcome"] != "ok" and moment(s) >= a), None)
    row = {"served": n_ok, "lost": len(window) - n_ok, "status": "no_disruption", "first_fail_slot": first,
           "first_fail_kind": None, "first_fail_outcome": None, "first_fail_in_window": None,
           "recovery_slot": None, "T_b_ns": None, "T_f_ns": None, "T_e_ns": None,
           "lower_b_ns": None, "lower_f_ns": None, "lower_e_ns": None, "checks": dict(sorted(checks.items()))}
    if first is None:
        return row
    bad = slots[first]
    f = bad["start_mono_ns"] if bad["admitted"] else bad["scheduled_mono_ns"]
    e = bad["end_mono_ns"] if bad["admitted"] else None
    row.update(first_fail_kind="admitted" if bad["admitted"] else bad["outcome"], first_fail_outcome=bad["outcome"],
               first_fail_in_window=lo <= bad["scheduled_mono_ns"] - t0 < hi)
    good = next((i for i in range(first + 1, len(slots)) if slots[i]["outcome"] == "ok"), None)
    if good is None:
        end = t0 + hi
        row.update(status="censored", lower_b_ns=end - b, lower_f_ns=end - f,
                   lower_e_ns=None if e is None else end - e)
    else:
        r = slots[good]["end_mono_ns"]
        row.update(status="recovered", recovery_slot=good, T_b_ns=r - b, T_f_ns=r - f,
                   T_e_ns=None if e is None else r - e)
    return row


def spread(values: list) -> dict:
    vals = [v for v in values if v is not None]
    return {"n": len(vals), "min_ms": ms(min(vals)) if vals else None,
            "median_ms": ms(nearest_rank(vals, 0.5)) if vals else None, "max_ms": ms(max(vals)) if vals else None}


def analyse(series_dir: Path) -> dict:
    series_dir = Path(series_dir)
    manifest = read_json(series_dir / "manifest.json")
    timing = read_json(series_dir / "series.json")["timing"]
    protocol = read_json(series_dir / "protocol.json")
    strategies, modes = protocol["strategies"], protocol["infrastructure_conditions"]
    post = timing["post_slots"]
    rows = []
    for asg in manifest["assignments"]:
        if asg["status"] != "executed":
            raise ValueError("%s: status %s" % (asg["run_id"], asg["status"]))
        run_dir = series_dir / "runs" / asg["run_id"]
        run = read_json(run_dir / "run.json")
        a, b = interval(run)
        for role in ROLES:
            slots = [x for x in read_jsonl(run_dir / ("%s.jsonl" % role)) if x.get("type") == "slot"]
            row = stream(slots, run["t0_mono_ns"], timing, a, b)
            row.update(run_id=asg["run_id"], block=asg["block"], strategy=asg["strategy"], mode=asg["mode"], client=role)
            rows.append(row)
    blocks = sorted({r["block"] for r in rows})
    by = {(r["block"], r["strategy"], r["mode"], r["client"]): r for r in rows}
    if len(by) != len(rows) or len(rows) != len(blocks) * len(strategies) * len(modes) * len(ROLES):
        raise ValueError("the series is not a complete set of pairs")
    pairs = []
    for blk in blocks:
        for st in strategies:
            for role in ROLES:
                s0, s1 = by[(blk, st, "static", role)], by[(blk, st, "switch", role)]
                pairs.append({"block": blk, "strategy": st, "client": role, "lost_static": s0["lost"],
                              "lost_switch": s1["lost"], "D_numerator_of_40": s1["lost"] - s0["lost"]})
    groups = {}
    for st in strategies:
        for role in ROLES:
            for mode in modes:
                members = [r for r in rows if r["strategy"] == st and r["client"] == role and r["mode"] == mode]
                disrupted = [r for r in members if r["status"] != "no_disruption"]
                rec = [r for r in members if r["status"] == "recovered"]
                cen = [r for r in members if r["status"] == "censored"]
                groups["%s/%s/%s" % (st, mode, role)] = {
                    "runs": len(members), "planned_in_window": post * len(members),
                    "served": sum(r["served"] for r in members), "lost": sum(r["lost"] for r in members),
                    "status": {s: sum(r["status"] == s for r in members) for s in STATUSES},
                    "first_fail_kind": {k: sum(r["first_fail_kind"] == k for r in disrupted) for k in FIRST_KINDS},
                    "first_fail_kind_recovered": {k: sum(r["first_fail_kind"] == k for r in rec) for k in FIRST_KINDS},
                    "first_fail_outcome": dict(sorted(Counter(r["first_fail_outcome"] for r in disrupted).items())),
                    "first_fail_outside_window": sum(r["first_fail_in_window"] is False for r in disrupted),
                    "T_b": spread([r["T_b_ns"] for r in rec]), "T_f": spread([r["T_f_ns"] for r in rec]),
                    "T_e": spread([r["T_e_ns"] for r in rec]),
                    "censored_lower_b": spread([r["lower_b_ns"] for r in cen]),
                    "censored_lower_f": spread([r["lower_f_ns"] for r in cen]),
                    "censored_lower_e": spread([r["lower_e_ns"] for r in cen]),
                }
    checks = Counter()
    for r in rows:
        checks.update(r["checks"])
    d_sum = {"%s/%s" % (st, role): sum(p["D_numerator_of_40"] for p in pairs if p["strategy"] == st and p["client"] == role)
             for st in strategies for role in ROLES}
    c_blocks = [next(p for p in pairs if p["block"] == blk and p["strategy"] == "cached_ip" and p["client"] == "probe")
                ["D_numerator_of_40"]
                - next(p for p in pairs if p["block"] == blk and p["strategy"] == "refresh_after_failure"
                       and p["client"] == "probe")["D_numerator_of_40"] for blk in blocks]
    return {"series_dir": series_dir.name, "kind": manifest.get("kind"), "evidence_kind": EVIDENCE_KIND,
            "definitions": "D1-D9 in the module docstring of analysis/pairs120.py",
            "pairs_count": len(pairs) // len(ROLES), "pairs": pairs, "groups": groups,
            "D_numerator_sums_of_1200": d_sum, "C_numerator_of_1200": sum(c_blocks),
            "C_by_block_of_40": c_blocks,
            "rule_checks": {k: checks.get(k, 0) for k in (
                "admitted_while_busy", "busy_without_outstanding_action", "deadline_field_differs",
                "ok_not_before_deadline", "skipped_late", "skipped_with_other_outcome",
                "tie_end_equals_deadline", "tie_prev_end_equals_planned")},
            "rows": sorted(rows, key=lambda r: (r["block"], r["strategy"], r["mode"], r["client"]))}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--series-dir", required=True, type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    result = analyse(args.series_dir)
    text = json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    if args.out:
        if args.out.exists():
            raise SystemExit("refusing to overwrite %s" % args.out)
        args.out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
