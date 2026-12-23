"""stand/ version 2: rules of evaluate_v2.py on invented journals, the adapter, the stored run
controls_run_v2 and live runs.

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_stand_controls_v2 -v

Classes Clock, Deliver, Negative, Content, Restart, Norm, Pair, Join and Adapter build journals or
messages in memory (no processes, no network).  Class StoredV2 re-evaluates stand/controls_run_v2
and compares with the stored evaluation.json.  Class ProcessesV2 starts the programs as separate
processes on 127.0.0.1 only; it is skipped with a message when 127.0.0.1 cannot be bound, and a
skip is not a pass.  Evidence kind: проверка программ на 127.0.0.1 (не опыт).
"""
import copy
import hashlib
import io
import json
import os
import random
import re
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

sys.dont_write_bytecode = True
STAND = Path(__file__).resolve().parents[1] / "stand"
if str(STAND) not in sys.path:
    sys.path.insert(0, str(STAND))

import adapter_v2 as AD  # noqa: E402
import evaluate_v2 as E  # noqa: E402
import run_controls_v2 as RC  # noqa: E402

MS = 1_000_000
DL = E.DEADLINE_NS
O = 10_000 * MS            # recipient perf_ns at open (recipient clock)
M0 = 50_000 * MS           # meter perf_ns at block_open (meter clock)
RUN, BLK, CTRL = "run-x", "b-q7", "C9"
SLOTS = (3, 10, 17, 24)
N_SLOTS = 36
PY = [sys.executable, "-X", "utf8", "-B"]
IDS = {"regular": {"run_id": RUN, "block": BLK, "session": "s-1", "task": "t-1", "operation": "o-1"},
       "additional": {"run_id": RUN, "block": BLK, "session": "s-2", "task": "t-2", "operation": "o-2"}}


def payload(side, n):
    return f"{IDS[side]['task']}|part{n}|nonce"


def dig(side, n):
    return hashlib.sha256(payload(side, n).encode("utf-8")).hexdigest()


def planned(side):
    return [{"request_id": f"p-{side[0]}{i}", "slot": s} for i, s in enumerate(SLOTS, 1)]


def clocks(u):
    c = {"implementation": "test", "resolution_ns": u, "resolution_s": u / 1e9, "adjustable": False, "monotonic": True}
    return {"monotonic": dict(c), "perf_counter": dict(c), "time": dict(c, adjustable=True, monotonic=False)}


def journal(role, clock, items, u=100, start=None):
    """items: (perf_ns, event, fields); sorted by time (stable) and numbered after a start record."""
    items = sorted(items, key=lambda x: x[0])
    t0 = (items[0][0] if items else 1) - 1
    out = [{"event": "start", "role": role, "clock_id": clock, "seq": 1, "perf_ns": t0, "mono_ns": t0,
            "wall_utc_ns": 1_800_000_000_000_000_000 + t0, "clocks": clocks(u), **(start or {})}]
    for n, (t, ev, f) in enumerate(items, 2):
        out.append({"event": ev, "role": role, "clock_id": clock, "seq": n, "perf_ns": t, "mono_ns": t,
                    "wall_utc_ns": 1_800_000_000_000_000_000 + t, **f})
    return out


REG = ((1, 1, 100 * MS), (2, 2, 200 * MS), (3, 3, 300 * MS))
C1_ADD = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 5, 500 * MS))
TWO_ADD = ((1, 3, 300 * MS), (2, 4, 400 * MS))


def probe_items(side, early=50 * MS, late=3200 * MS, skip=()):
    out = []
    for n in (1, 2, 3):
        for kind, at in (("early", early), ("late", late)):
            if (kind, n) in skip:
                continue
            out.append((O + at + n * 1000, "probe", {**IDS[side], "part": n, "probe_id": f"{side}-{kind}-{n}"}))
    return out


def build(reg=REG, add=(), hb=None, close_at=None, u_r=100, u_m=100, lat=None, status=None, drop_req=(),
          meter_close=True, probes=None, extra_recipient=(), coord_extra=(), extra_journals=None):
    """parts: (part, tick, ns after open[, side whose content is sent])"""
    rec = [(O, "open", {**IDS["regular"], "operation_type": "deliver-3-parts"}),
           (O, "open", {**IDS["additional"], "operation_type": "deliver-3-parts"})]
    for side, parts in (("regular", reg), ("additional", add)):
        for p in parts:
            n, tick, at = p[:3]
            src = p[3] if len(p) > 3 else side
            rec.append((O + at, "part", {**IDS[side], "part": n, "tick": tick, "payload_sha256": dig(src, n),
                                         "payload_bytes": 20}))
    if probes is None:
        probes = probe_items("regular") + probe_items("additional")
    rec += probes
    hb = [O + k * 100 * MS for k in range(1, 35)] if hb is None else hb
    rec += [(t, "heartbeat", {"hb": i, "open_tasks": 2}) for i, t in enumerate(hb, 1)]
    if close_at is not None:
        rec.append((close_at, "close", {"reason": "stop"}))
    rec += list(extra_recipient)
    lat, status = lat or {}, status or {}
    met = [(M0, "block_open", {"run_id": RUN, "block": BLK, "period_ns": 100 * MS, "duration_ns": 3500 * MS,
                               "norm_ns": E.NORM_NS, "latency_uncertainty_ns": u_m,
                               "tasks": [{**{k: IDS[s][k] for k in ("session", "task", "operation")},
                                          "operation_type": "deliver-3-parts", "planned": planned(s)}
                                         for s in E.SIDES]})]
    for s in E.SIDES:
        pmap = {p["slot"]: p["request_id"] for p in planned(s)}
        for slot in range(1, N_SLOTS + 1):
            if (s, slot) in drop_req:
                continue
            sent = M0 + (slot - 1) * 100 * MS
            L = lat.get((s, slot), 2 * MS)
            st = status.get((s, slot), "ok")
            rid = pmap.get(slot, f"{IDS[s]['task']}:{slot:03d}")
            met.append((sent + L, "request", {**IDS[s], "request_id": rid, "planned": slot in pmap, "req_seq": slot,
                                              "sent_perf_ns": sent, "answered_perf_ns": sent + L, "latency_ns": L,
                                              "latency_uncertainty_ns": u_m, "status": st,
                                              "class": E.request_class(st, L, u_m)}))
    if meter_close:
        met.append((M0 + 3600 * MS, "block_close", {"run_id": RUN, "block": BLK,
                                                     "scheduled": {IDS[s]["task"]: N_SLOTS for s in E.SIDES}}))
    coord = [(1, "run_start", {"run_id": RUN}),
             (2, "declare_block", {"run_id": RUN, "block": BLK, "control": CTRL, "order": 1})]
    for i, s in enumerate(E.SIDES):
        coord.append((3 + i, "declare", {**IDS[s], "side": s, "operation_type": "deliver-3-parts",
                                         "parts": [{"part": n, "sha256": dig(s, n)} for n in (1, 2, 3)],
                                         "planned": planned(s)}))
    coord.append((5, "block_start", {"run_id": RUN, "block": BLK}))
    coord += [(6 + i, ev, f) for i, (ev, f) in enumerate(coord_extra)]
    out = {"coordinator.jsonl": journal("coordinator", "coord-1", coord),
           "recipient-A.jsonl": journal("recipient", "rcp-A", rec, u=u_r),
           "meter-M.jsonl": journal("meter", "met-M", met, u=u_m)}
    out.update(extra_journals or {})
    return out


def ev(j):
    return E.evaluate_journals(j)


def task(res, side):
    return next(t for t in res["tasks"] if t["side"] == side)


def pair(res):
    return res["pairs"][0]


def renumber(recs):
    for n, r in enumerate(recs, 1):
        r["seq"] = n
    return recs


class Clock(unittest.TestCase):
    """Comparisons with the clock uncertainty u (boundaries of the rule)."""

    def test_deadline_inclusive_on_an_exact_clock(self):
        self.assertEqual(E.deadline_class(DL, 0), "in_time")
        self.assertEqual(E.deadline_class(DL + 1, 0), "late")

    def test_deadline_with_uncertainty(self):
        self.assertEqual(E.deadline_class(DL - 100, 100), "in_time")
        self.assertEqual(E.deadline_class(DL - 99, 100), "indeterminate")
        self.assertEqual(E.deadline_class(DL, 100), "indeterminate")
        self.assertEqual(E.deadline_class(DL + 100, 100), "indeterminate")
        self.assertEqual(E.deadline_class(DL + 101, 100), "late")

    def test_norm_100_ms_inclusive_on_an_exact_clock(self):
        self.assertEqual(E.request_class("ok", 100 * MS, 0), "within")
        self.assertEqual(E.request_class("ok", 100 * MS + 1, 0), "exceeded")

    def test_norm_with_uncertainty(self):
        self.assertEqual(E.request_class("ok", 100 * MS - 100, 100), "within")
        self.assertEqual(E.request_class("ok", 100 * MS, 100), "indeterminate")
        self.assertEqual(E.request_class("ok", 100 * MS + 100, 100), "indeterminate")
        self.assertEqual(E.request_class("ok", 100 * MS + 101, 100), "exceeded")
        self.assertEqual(E.request_class("timeout", 1, 100), "exceeded")

    def test_meter_and_evaluator_classify_alike(self):
        import meter_v2
        for L in (0, 100 * MS - 100, 100 * MS - 99, 100 * MS, 100 * MS + 100, 100 * MS + 101, 300 * MS):
            for u in (1, 100, 15_625_000):
                self.assertEqual(meter_v2.classify("ok", L, u), E.request_class("ok", L, u), (L, u))

    def test_other_clock_origins_do_not_change_results(self):
        base = ev(build(add=TWO_ADD))
        j = build(add=TWO_ADD)
        for r in j["meter-M.jsonl"]:
            for f in ("perf_ns", "sent_perf_ns", "answered_perf_ns"):
                if f in r:
                    r[f] += 7 * 10 ** 15
        for r in j["coordinator.jsonl"]:
            r["perf_ns"] += 3 * 10 ** 12
        again = ev(j)
        strip = lambda res: [(t["outcome"], t["failed_conditions"], t["norm"]["planned"]["state"],
                              t["norm"]["background"]["state"]) for t in res["tasks"]]
        self.assertEqual(strip(again), strip(base))
        self.assertEqual(again["pairs"][0]["pair_outcome"], "success")

    def test_journal_records_clock_information(self):
        import stand_common_v2 as sc
        info = sc.clock_info()
        for name in ("monotonic", "perf_counter"):
            for f in ("implementation", "resolution_ns", "resolution_s", "adjustable"):
                self.assertIn(f, info[name])
            self.assertGreaterEqual(info[name]["resolution_ns"], 1)

    def test_start_without_clock_information_refused(self):
        j = build()
        del j["recipient-A.jsonl"][0]["clocks"]
        with self.assertRaises(E.JoinError):
            ev(j)


class Deliver(unittest.TestCase):
    def test_third_part_after_fourth_attempt_delivered(self):
        extra = [(O + 100 * MS, "refusal", {**IDS["additional"], "tick": 1, "part": 1, "status": 410}),
                 (O + 200 * MS, "renewal", {**IDS["additional"], "tick": 2})]
        t = task(ev(build(add=C1_ADD, extra_recipient=extra)), "additional")
        self.assertEqual(t["outcome"], "delivered")
        self.assertTrue(t["third_part_after_fourth_attempt"]["after"])
        self.assertEqual(t["third_part"]["tick"], 5)
        self.assertEqual(t["third_part"]["deadline_class"], "in_time")

    def test_deadline_boundary_with_u_100(self):
        for at, want in ((DL - 100, "delivered"), (DL, "unknown"), (DL + 101, "not_delivered")):
            add = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 30, at))
            t = task(ev(build(add=add)), "additional")
            self.assertEqual(t["outcome"], want, at)

    def test_deadline_boundary_with_u_1(self):
        for at, want in ((DL - 1, "delivered"), (DL, "unknown"), (DL + 2, "not_delivered")):
            add = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 30, at))
            t = task(ev(build(add=add, u_r=1)), "additional")
            self.assertEqual(t["outcome"], want, at)

    def test_repeated_part_counts_once(self):
        add = ((1, 3, 300 * MS), (1, 4, 400 * MS), (2, 5, 500 * MS))
        t = task(ev(build(add=add)), "additional")
        self.assertEqual(t["parts_matching"], [1, 2])
        self.assertEqual(t["outcome"], "not_delivered")

    def test_no_open_is_unknown(self):
        j = build()
        j["recipient-A.jsonl"] = renumber([r for r in j["recipient-A.jsonl"]
                                           if not (r.get("task") == "t-2")])
        self.assertEqual(task(ev(j), "additional")["outcome"], "unknown")


class Negative(unittest.TestCase):
    def test_two_parts_all_conditions_not_delivered(self):
        t = task(ev(build(add=TWO_ADD)), "additional")
        self.assertEqual(t["outcome"], "not_delivered")
        self.assertEqual(t["failed_conditions"], [])
        self.assertTrue(all(t["conditions"].values()))

    def test_observation_lost_before_deadline_unknown(self):
        hb = [O + k * 100 * MS for k in range(1, 10)]          # last at 900 ms
        probes = probe_items("regular", late=800 * MS) + probe_items("additional", late=800 * MS)
        t = task(ev(build(add=TWO_ADD, hb=hb, probes=probes)), "additional")
        self.assertEqual(t["outcome"], "unknown")
        self.assertIn("coverage_to_deadline", t["failed_conditions"])
        self.assertIn("write_channel", t["failed_conditions"])

    def test_coverage_mark_at_deadline_needs_u(self):
        hb = [O + k * 100 * MS for k in range(1, 30)]                 # last at 2900 ms
        t = task(ev(build(add=TWO_ADD, hb=hb + [O + DL], probes=[])), "additional")
        self.assertFalse(t["conditions"]["coverage_to_deadline"])     # D - u = DL - 100 < DL
        t2 = task(ev(build(add=TWO_ADD, hb=hb + [O + DL + 100], probes=[])), "additional")
        self.assertTrue(t2["conditions"]["coverage_to_deadline"])     # D - u = DL: deadline included
        self.assertEqual(t2["failed_conditions"], ["write_channel"])

    def test_gap_250_ms_boundary_with_u(self):
        g_ok = 250 * MS - 100                                   # gap + u = 250 ms
        hb = [O + k * g_ok for k in range(1, 15)]
        t = task(ev(build(add=TWO_ADD, hb=hb, probes=[])), "additional")
        self.assertTrue(t["conditions"]["continuity_250ms"])
        g_bad = 250 * MS - 99
        hb2 = [O + k * g_bad for k in range(1, 15)]
        t2 = task(ev(build(add=TWO_ADD, hb=hb2, probes=[])), "additional")
        self.assertFalse(t2["conditions"]["continuity_250ms"])

    def test_gap_alone_makes_unknown(self):
        # every record of the recipient clock is a mark; parts and probes end at 400 ms
        hb = [O + k * 100 * MS for k in range(1, 11)] + [O + 1500 * MS + k * 100 * MS for k in range(0, 25)]
        t = task(ev(build(add=TWO_ADD, hb=hb)), "additional")
        self.assertEqual(t["outcome"], "unknown")
        self.assertEqual(t["failed_conditions"], ["continuity_250ms"])

    def test_close_before_deadline_unknown(self):
        hb = [O + k * 100 * MS for k in range(1, 29)]
        t = task(ev(build(add=TWO_ADD, hb=hb, close_at=O + 2900 * MS,
                          probes=probe_items("regular", late=2800 * MS) + probe_items("additional", late=2800 * MS))),
                 "additional")
        self.assertEqual(t["outcome"], "unknown")
        self.assertTrue(t["coverage"]["closed_before_deadline"])

    def test_missing_late_probe_of_one_part_unknown(self):
        probes = probe_items("regular") + probe_items("additional", skip={("late", 3)})
        t = task(ev(build(add=TWO_ADD, probes=probes)), "additional")
        self.assertEqual(t["outcome"], "unknown")
        self.assertEqual(t["failed_conditions"], ["write_channel"])
        self.assertFalse(t["write_channel"]["3"]["ok"])
        self.assertTrue(t["write_channel"]["1"]["ok"])

    def test_missing_early_probe_unknown(self):
        probes = probe_items("regular") + probe_items("additional", skip={("early", 2)})
        t = task(ev(build(add=TWO_ADD, probes=probes)), "additional")
        self.assertEqual(t["failed_conditions"], ["write_channel"])

    def test_late_third_part_with_all_conditions_not_delivered(self):
        add = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 31, DL + 200))
        t = task(ev(build(add=add)), "additional")
        self.assertEqual(t["outcome"], "not_delivered")
        self.assertEqual(t["third_part"]["deadline_class"], "late")

    def test_seq_gap_makes_both_unknown(self):
        j = build(add=TWO_ADD)
        r = j["recipient-A.jsonl"]
        i = next(i for i, x in enumerate(r) if x["event"] == "heartbeat")
        del r[i]
        res = ev(j)
        self.assertEqual(task(res, "additional")["outcome"], "unknown")
        self.assertEqual(task(res, "regular")["outcome"], "unknown")
        self.assertIn("sequence_integrity", task(res, "additional")["failed_conditions"])

    def test_seq_repeat_makes_unknown(self):
        j = build(add=TWO_ADD)
        r = j["recipient-A.jsonl"]
        hbs = [x for x in r if x["event"] == "heartbeat"]
        dup = dict(hbs[5])
        dup["hb"] = 999
        r.append(dup)
        t = task(ev(j), "additional")
        self.assertEqual(t["outcome"], "unknown")
        self.assertIn("sequence_integrity", t["failed_conditions"])

    def test_decreasing_perf_makes_unknown(self):
        j = build(add=TWO_ADD)
        r = j["recipient-A.jsonl"]
        hbs = [x for x in r if x["event"] == "heartbeat"]
        hbs[3]["perf_ns"] = hbs[2]["perf_ns"] - 1
        self.assertIn("sequence_integrity", task(ev(j), "additional")["failed_conditions"])


class Content(unittest.TestCase):
    def test_part_of_other_task_with_right_number_detected(self):
        add = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 5, 500 * MS, "regular"))
        t = task(ev(build(add=add)), "additional")
        self.assertNotEqual(t["outcome"], "delivered")
        self.assertEqual(t["outcome"], "unknown")
        self.assertEqual(t["parts_matching"], [1, 2])
        self.assertEqual(len(t["foreign_parts"]), 1)
        f = t["foreign_parts"][0]
        self.assertEqual((f["part"], f["content_of"]["task"], f["content_of"]["part"]), (3, "t-1", 3))
        self.assertEqual(t["failed_conditions"], ["content_integrity"])

    def test_other_part_of_same_task_detected(self):
        add = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 5, 500 * MS))
        j = build(add=add)
        r = next(x for x in j["recipient-A.jsonl"] if x["event"] == "part" and x["task"] == "t-2" and x["part"] == 3)
        r["payload_sha256"] = dig("additional", 1)
        t = task(ev(j), "additional")
        self.assertEqual(t["foreign_parts"][0]["content_of"]["part"], 1)
        self.assertEqual(t["outcome"], "unknown")

    def test_unexpected_content_detected(self):
        j = build(add=C1_ADD)
        r = next(x for x in j["recipient-A.jsonl"] if x["event"] == "part" and x["task"] == "t-2" and x["part"] == 2)
        r["payload_sha256"] = "0" * 64
        t = task(ev(j), "additional")
        self.assertEqual(t["parts_matching"], [1, 3])
        self.assertEqual(len(t["unexpected_parts"]), 1)
        self.assertEqual(t["outcome"], "unknown")

    def test_part_number_outside_1_3_is_integrity_failure(self):
        extra = [(O + 450 * MS, "reject", {**IDS["additional"], "kind": "attempt", "reason": "part number", "part": 4})]
        t = task(ev(build(add=TWO_ADD, extra_recipient=extra)), "additional")
        self.assertEqual(t["failed_conditions"], ["content_integrity"])
        self.assertEqual(t["invalid_part_numbers"][0]["part"], 4)

    def test_correct_third_after_foreign_one_still_delivered(self):
        add = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 5, 500 * MS, "regular"), (3, 6, 600 * MS))
        t = task(ev(build(add=add)), "additional")
        self.assertEqual(t["outcome"], "delivered")
        self.assertEqual(t["third_part"]["tick"], 6)
        self.assertIn("content_integrity", t["failed_conditions"])


def succ_journal(prev="rcp-A", clock="rcp-B", items=()):
    base = [(900_000 * MS + k * 100 * MS, "heartbeat", {"hb": k, "open_tasks": 0}) for k in range(1, 5)]
    return {f"recipient-{clock}.jsonl": journal("recipient", clock, base + list(items),
                                                start={"previous_clock_id": prev})}


class Restart(unittest.TestCase):
    def test_unexplained_successor_makes_negative_unknown(self):
        j = build(add=TWO_ADD, extra_journals=succ_journal(),
                  coord_extra=[("role_hello", {"node_role": "recipient", "node_clock_id": "rcp-B"})])
        res = ev(j)
        t = task(res, "additional")
        self.assertEqual(t["outcome"], "unknown")
        self.assertEqual(t["failed_conditions"], ["no_unexplained_restart"])
        self.assertEqual(t["successor_starts"], [{"clock_id": "rcp-B", "explained": False}])
        self.assertEqual(task(res, "regular")["outcome"], "delivered")

    def test_successor_without_any_coordinator_record_unexplained(self):
        t = task(ev(build(add=TWO_ADD, extra_journals=succ_journal())), "additional")
        self.assertEqual(t["failed_conditions"], ["no_unexplained_restart"])

    def test_planned_restart_recorded_before_hello_explained(self):
        j = build(add=TWO_ADD, extra_journals=succ_journal(),
                  coord_extra=[("restart_planned", {"run_id": RUN, "block": BLK, "previous_clock_id": "rcp-A",
                                                    "graceful": True}),
                               ("role_hello", {"node_role": "recipient", "node_clock_id": "rcp-B"})])
        t = task(ev(j), "additional")
        self.assertEqual(t["outcome"], "not_delivered")
        self.assertTrue(t["successor_starts"][0]["explained"])

    def test_planned_restart_recorded_after_hello_unexplained(self):
        j = build(add=TWO_ADD, extra_journals=succ_journal(),
                  coord_extra=[("role_hello", {"node_role": "recipient", "node_clock_id": "rcp-B"}),
                               ("restart_planned", {"run_id": RUN, "block": BLK, "previous_clock_id": "rcp-A",
                                                    "graceful": True})])
        self.assertEqual(task(ev(j), "additional")["outcome"], "unknown")

    def test_record_of_task_on_other_clock_makes_unknown(self):
        items = [(900_050 * MS, "reject", {**IDS["additional"], "kind": "attempt", "reason": "task not open",
                                           "part": 3, "tick": 15})]
        j = build(add=TWO_ADD, extra_journals=succ_journal(prev=None, items=items))
        t = task(ev(j), "additional")
        self.assertEqual(t["outcome"], "unknown")
        self.assertEqual(t["failed_conditions"], ["single_recipient_clock"])

    def test_part_on_other_clock_without_open_refused(self):
        items = [(900_050 * MS, "part", {**IDS["additional"], "part": 3, "tick": 15, "payload_sha256": dig("additional", 3)})]
        j = build(add=TWO_ADD)
        j["recipient-X.jsonl"] = journal("recipient", "rcp-X", items)
        j["recipient-A.jsonl"] = renumber([r for r in j["recipient-A.jsonl"] if r.get("task") != "t-2"])
        with self.assertRaises(E.JoinError):
            ev(j)


class Norm(unittest.TestCase):
    def norm(self, side="additional", **kw):
        return task(ev(build(add=TWO_ADD, **kw)), side)["norm"]

    def test_held(self):
        n = self.norm()
        self.assertEqual((n["planned"]["state"], n["background"]["state"]), ("held", "held"))
        self.assertEqual(n["planned"]["declared"], ["p-a1", "p-a2", "p-a3", "p-a4"])

    def test_loss_of_exactly_one_planned_request(self):
        n = self.norm(drop_req={("additional", 10)})
        self.assertEqual(n["planned"]["state"], "unknown")
        self.assertEqual(n["planned"]["missing"], ["p-a2"])
        self.assertEqual(n["planned"]["violations"], [])
        self.assertEqual(n["background"]["state"], "unknown")
        res = ev(build(add=TWO_ADD, drop_req={("additional", 10)}))
        self.assertEqual(pair(res)["planned_norm_block"], "unknown")
        self.assertEqual(pair(res)["planned_missing"], ["p-a2"])
        self.assertEqual(pair(res)["pair_outcome"], "unknown")

    def test_loss_of_a_non_planned_request_leaves_planned_held(self):
        n = self.norm(drop_req={("additional", 11)})
        self.assertEqual((n["planned"]["state"], n["background"]["state"]), ("held", "unknown"))

    def test_exceedance_on_exactly_one_planned_request(self):
        res = ev(build(add=TWO_ADD, lat={("additional", 17): 150 * MS}))
        n = task(res, "additional")["norm"]
        self.assertEqual(n["planned"]["state"], "violated")
        v = n["planned"]["violations"]
        self.assertEqual([(x["request_id"], x["task"], x["slot"]) for x in v], [("p-a3", "t-2", 17)])
        self.assertEqual(n["background"]["state"], "violated")
        self.assertEqual(task(res, "regular")["norm"]["planned"]["state"], "held")
        self.assertEqual(pair(res)["planned_violations"][0]["request_id"], "p-a3")
        self.assertEqual(pair(res)["pair_outcome"], "not_successful")

    def test_exceedance_on_non_planned_request_only_background(self):
        n = self.norm(lat={("additional", 5): 150 * MS})
        self.assertEqual((n["planned"]["state"], n["background"]["state"]), ("held", "violated"))
        self.assertEqual(n["background"]["violations"][0]["request_id"], "t-2:005")

    def test_planned_100_ms_boundary_with_u(self):
        self.assertEqual(self.norm(lat={("additional", 3): 100 * MS - 100})["planned"]["state"], "held")
        n = self.norm(lat={("additional", 3): 100 * MS})
        self.assertEqual(n["planned"]["state"], "unknown")
        self.assertEqual(n["planned"]["indeterminate"][0]["request_id"], "p-a1")
        self.assertEqual(self.norm(lat={("additional", 3): 100 * MS + 101})["planned"]["state"], "violated")

    def test_planned_100_ms_boundary_with_u_1(self):
        self.assertEqual(self.norm(u_m=1, lat={("additional", 3): 100 * MS - 1})["planned"]["state"], "held")
        self.assertEqual(self.norm(u_m=1, lat={("additional", 3): 100 * MS})["planned"]["state"], "unknown")
        self.assertEqual(self.norm(u_m=1, lat={("additional", 3): 100 * MS + 2})["planned"]["state"], "violated")

    def test_status_not_ok_on_planned_is_violated(self):
        self.assertEqual(self.norm(status={("additional", 24): "timeout"})["planned"]["state"], "violated")

    def test_missing_block_close_background_unknown_planned_held(self):
        n = self.norm(meter_close=False)
        self.assertEqual((n["planned"]["state"], n["background"]["state"]), ("held", "unknown"))

    def test_meter_sequence_broken_makes_both_unknown(self):
        j = build(add=TWO_ADD, lat={("additional", 17): 150 * MS})
        m = j["meter-M.jsonl"]
        del m[5]
        n = task(ev(j), "additional")["norm"]
        self.assertEqual((n["planned"]["state"], n["background"]["state"]), ("unknown", "unknown"))


class Pair(unittest.TestCase):
    def test_success(self):
        self.assertEqual(pair(ev(build(add=TWO_ADD)))["pair_outcome"], "success")

    def test_background_violation_alone_does_not_decide_pair(self):
        p = pair(ev(build(add=TWO_ADD, lat={("regular", 5): 150 * MS})))
        self.assertEqual((p["background_norm_block"], p["planned_norm_block"], p["pair_outcome"]),
                         ("violated", "held", "success"))

    def test_both_delivered_not_successful(self):
        self.assertEqual(pair(ev(build(add=C1_ADD)))["pair_outcome"], "not_successful")

    def test_known_false_outweighs_unknown(self):
        p = pair(ev(build(add=TWO_ADD, drop_req={("additional", 10)}, lat={("regular", 3): 300 * MS})))
        self.assertEqual((p["planned_norm_additional"], p["planned_norm_regular"], p["pair_outcome"]),
                         ("unknown", "violated", "not_successful"))


class Join(unittest.TestCase):
    def refused(self, j, text):
        with self.assertRaises(E.JoinError) as cm:
            ev(j)
        self.assertIn(text, str(cm.exception))

    def test_row_and_file_order_do_not_matter(self):
        base = ev(build(add=C1_ADD))
        j = build(add=C1_ADD)
        rnd = random.Random(11)
        shuffled = {}
        for name in reversed(sorted(j)):
            recs = list(j[name])
            rnd.shuffle(recs)
            shuffled[name] = recs
        self.assertEqual(ev(shuffled), base)

    def test_version1_journal_refused(self):
        j = build()
        for r in j["recipient-A.jsonl"]:
            del r["perf_ns"]
        self.refused(j, "version-1")

    def test_undeclared_task_refused(self):
        extra = [(O + 5 * MS, "part", {**IDS["additional"], "task": "t-9", "part": 1, "tick": 1, "payload_sha256": "x"})]
        self.refused(build(extra_recipient=extra), "undeclared task")

    def test_duplicate_open_refused(self):
        extra = [(O + 5 * MS, "open", {**IDS["additional"], "operation_type": "deliver-3-parts"})]
        self.refused(build(extra_recipient=extra), "duplicate open")

    def test_declaration_after_block_start_refused(self):
        j = build()
        c = j["coordinator.jsonl"]
        d = next(r for r in c if r["event"] == "declare" and r["side"] == "additional")
        c.remove(d)
        c.insert(next(i for i, r in enumerate(c) if r["event"] == "block_start") + 1, d)
        for n, r in enumerate(renumber(c), 1):
            r["perf_ns"] = r["mono_ns"] = n
        self.refused(j, "declared after its block started")

    def test_identifier_carrying_side_refused(self):
        j = build()
        for name, recs in j.items():
            for r in recs:
                if r.get("task") == "t-2":
                    r["task"] = "t-additional"
                for t in r.get("tasks", []):
                    if t["task"] == "t-2":
                        t["task"] = "t-additional"
                if "scheduled" in r:
                    r["scheduled"] = {("t-additional" if k == "t-2" else k): v for k, v in r["scheduled"].items()}
        self.refused(j, "not opaque")

    def test_identifier_equal_to_control_token_refused(self):
        j = build()
        for recs in j.values():
            for r in recs:
                if r.get("session") == "s-1":
                    r["session"] = "x-c9"
                for t in r.get("tasks", []):
                    if t["session"] == "s-1":
                        t["session"] = "x-c9"
        self.refused(j, "not opaque")

    def test_repeated_identifier_refused(self):
        j = build()
        for recs in j.values():
            for r in recs:
                if r.get("operation") == "o-2":
                    r["operation"] = "o-1"
                for t in r.get("tasks", []):
                    if t["operation"] == "o-2":
                        t["operation"] = "o-1"
        with self.assertRaises(E.JoinError):
            ev(j)

    def test_duplicate_request_id_refused(self):
        j = build()
        m = j["meter-M.jsonl"]
        dup = copy.deepcopy(next(r for r in m if r["event"] == "request" and not r["planned"]))
        dup["req_seq"] = 99
        m.insert(len(m) - 1, dup)
        renumber(m)
        self.refused(j, "duplicate request_id")

    def test_recorded_class_must_match_rule(self):
        j = build()
        r = next(r for r in j["meter-M.jsonl"] if r["event"] == "request")
        r["class"] = "exceeded"
        self.refused(j, "recorded class")

    def test_latency_must_be_difference_of_one_clock(self):
        j = build()
        r = next(r for r in j["meter-M.jsonl"] if r["event"] == "request")
        r["latency_ns"] += 1
        self.refused(j, "answered - sent")

    def test_planned_id_with_wrong_slot_refused(self):
        j = build()
        r = next(r for r in j["meter-M.jsonl"] if r.get("request_id") == "p-a1")
        r["req_seq"] = 4
        self.refused(j, "planned request")

    def test_block_open_differing_from_declaration_refused(self):
        j = build()
        bo = next(r for r in j["meter-M.jsonl"] if r["event"] == "block_open")
        bo["tasks"][1]["planned"][0]["request_id"] = "p-zz"
        self.refused(j, "differs from the declaration")

    def test_open_acknowledgement_must_match_recipient_open(self):
        j = build(coord_extra=[("open_acknowledged", {**IDS["additional"], "recipient_clock_id": "rcp-A", "ack_seq": 2})])
        o = next(r for r in j["recipient-A.jsonl"] if r["event"] == "open" and r["task"] == "t-2")
        if o["seq"] == 2:
            self.skipTest("builder put the additional open at seq 2")
        self.refused(j, "disagrees with the recipient's open")

    def test_same_clock_in_two_files_refused(self):
        j = build()
        j["recipient-B.jsonl"] = copy.deepcopy(j["recipient-A.jsonl"])
        self.refused(j, "appears in two journals")

    def test_coordinator_sequence_broken_refused(self):
        j = build()
        del j["coordinator.jsonl"][2]
        self.refused(j, "coordinator journal lacks sequence integrity")


class Adapter(unittest.TestCase):
    def ids(self):
        return {"run_id": "r", "block": "b-1", "session": "s", "task": "t", "operation": "o"}

    def test_open_valid(self):
        self.assertIsNone(AD.check_open(AD.make_open(self.ids(), "deliver-3-parts", "lease-1")))

    def test_open_with_side_or_condition_refused(self):
        for f in ("side", "condition", "reference", "block_number", "plan_order"):
            m = AD.make_open(self.ids(), "deliver-3-parts", "lease-1")
            m[f] = "x"
            self.assertIn("forbidden", AD.check_open(m), f)

    def test_open_with_empty_identifier_refused(self):
        for k in AD.TASK_IDS + ("operation_type",):
            m = AD.make_open(self.ids(), "deliver-3-parts", "lease-1")
            m[k] = ""
            self.assertIsNotNone(AD.check_open(m), k)

    def test_open_format_marked_provisional(self):
        self.assertEqual(AD.FORMAT, "stand-v2-provisional")
        m = AD.make_open(self.ids(), "deliver-3-parts", "lease-1")
        m["format"] = "other"
        self.assertEqual(AD.check_open(m), "format")

    def test_block_needs_exactly_four_planned(self):
        t = {"session": "s", "task": "t", "operation": "o", "operation_type": "deliver-3-parts",
             "planned": [{"request_id": f"p{i}", "slot": i} for i in (1, 2, 3, 4)]}
        self.assertIsNone(AD.check_block(AD.make_block("r", "b", [t], 100, 3500)))
        t3 = dict(t, planned=t["planned"][:3])
        self.assertIsNotNone(AD.check_block(AD.make_block("r", "b", [t3], 100, 3500)))
        bad = AD.make_block("r", "b", [t], 100, 3500)
        bad["tasks"][0]["side"] = "regular"
        self.assertIn("forbidden", AD.check_block(bad))

    def test_coordinator_messages_carry_no_side(self):
        scen = json.loads((STAND / "scenario_controls_v2.json").read_text(encoding="utf-8"))
        plan = RC.build_plan(scen, "run-t")
        for pb in plan:
            for s in E.SIDES:
                t = pb["tasks"][s]
                m = AD.make_open(t["ids"], "deliver-3-parts", "lease-1")
                self.assertIsNone(AD.check_open(m))
                text = json.dumps(m)
                self.assertNotIn("regular", text)
                self.assertNotIn("additional", text)
                self.assertNotIn(pb["control"], text)
            tasks = [{**pb["tasks"][s]["ids"], "operation_type": "deliver-3-parts", "planned": pb["tasks"][s]["planned"]}
                     for s in E.SIDES]
            b = AD.make_block("run-t", pb["block"], tasks, 100, 3500)
            self.assertIsNone(AD.check_block(b))
            self.assertNotIn("regular", json.dumps(b))
            self.assertNotIn(f'"{pb["control"]}"', json.dumps(b))

    def test_part_payload_names_its_own_key(self):
        ids = self.ids()
        p = json.loads(RC.payload_text(ids, 2, "ab"))
        self.assertEqual({k: p[k] for k in AD.TASK_IDS}, ids)
        self.assertEqual(p["part"], 2)


RUN_DIR = STAND / "controls_run_v2"


class StoredV2(unittest.TestCase):
    def setUp(self):
        if not (RUN_DIR / "evaluation.json").is_file():
            self.skipTest("stand/controls_run_v2 is not present")

    def test_reevaluation_equals_stored_json(self):
        stored = json.loads((RUN_DIR / "evaluation.json").read_text(encoding="utf-8"))
        again = E.evaluate_dir(RUN_DIR)
        self.assertEqual(json.loads(E.dumps(again)), stored)
        self.assertEqual(E.dumps(again), (RUN_DIR / "evaluation.json").read_text(encoding="utf-8"))

    def test_recount_command_reproduces_stored_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "ev.json"
            r = subprocess.run(PY + [str(STAND / "evaluate_v2.py"), str(RUN_DIR), "--out", str(out)],
                               capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(out.read_bytes(), (RUN_DIR / "evaluation.json").read_bytes())

    def test_expected_results_reproduced(self):
        ev_ = json.loads((RUN_DIR / "evaluation.json").read_text(encoding="utf-8"))
        scen = json.loads((RUN_DIR / "scenario.json").read_text(encoding="utf-8"))
        checks = RC.check_expectations(ev_, scen)
        self.assertTrue(checks and all(c["ok"] for c in checks), [c for c in checks if not c["ok"]])
        stored = json.loads((RUN_DIR / "expectations.json").read_text(encoding="utf-8"))
        self.assertEqual(stored["checks"], json.loads(json.dumps(checks)))
        self.assertTrue(stored["all_reproduced"])
        self.assertEqual([p["control"] for p in ev_["pairs"]], ["C1", "C2", "C3", "C4", "C5", "C6", "C7"])
        self.assertEqual(ev_["evidence_kind"], "проверка программ на 127.0.0.1 (не опыт)")

    def test_scenario_copy_equals_input(self):
        self.assertEqual((RUN_DIR / "scenario.json").read_bytes(), (STAND / "scenario_controls_v2.json").read_bytes())

    def test_no_absolute_paths_or_addresses_stored(self):
        paths = re.compile(r"[A-Za-z]:[\\/]|/home/|/Users/|\\\\Users\\\\")
        addrs = re.compile(r"\b\d{1,3}(\.\d{1,3}){3}:\d+|localhost:\d+")
        for p in RUN_DIR.rglob("*"):
            if p.is_file():
                text = p.read_text(encoding="utf-8")
                self.assertIsNone(paths.search(text), p.name)
                self.assertIsNone(addrs.search(text), p.name)

    def test_recipient_meter_service_never_saw_side_or_control(self):
        names = [p for p in (RUN_DIR / "journals").glob("*.jsonl")
                 if p.name.split("-")[0] in ("recipient", "meter", "service", "client")]
        self.assertTrue(names)
        for p in names:
            text = p.read_text(encoding="utf-8")
            for word in ("regular", "additional", '"side"', '"control"', '"order"'):
                self.assertNotIn(word, text, p.name)
            for c in ("C1", "C2", "C3", "C4", "C5", "C6", "C7"):
                self.assertNotIn(f'"{c}"', text, p.name)

    def test_every_journal_starts_with_clock_information(self):
        for p in (RUN_DIR / "journals").glob("*.jsonl"):
            first = json.loads(p.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(first["event"], "start", p.name)
            for name in ("monotonic", "perf_counter"):
                for f in ("implementation", "resolution_ns", "adjustable"):
                    self.assertIn(f, first["clocks"][name], p.name)

    def test_stored_v1_run_untouched_by_v2(self):
        self.assertTrue((STAND / "controls_run" / "evaluation.json").is_file())
        import evaluate as E1
        self.assertEqual(E1.dumps(E1.evaluate_dir(STAND / "controls_run")),
                         (STAND / "controls_run" / "evaluation.json").read_text(encoding="utf-8"))
        with self.assertRaises(E.JoinError):
            E.evaluate_dir(STAND / "controls_run")


def can_bind():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
        return True
    except OSError:
        return False


def start_node(role, d, env_extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("STAND_")}
    env.update({"STAND_BIND": "127.0.0.1:0", **(env_extra or {})})
    p = subprocess.Popen(PY + [str(STAND / "node_v2.py"), "--role", role, "--journal-dir", str(d)],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", env=env)
    line = p.stdout.readline().split()
    if not line or line[0] != "READY":
        p.kill()
        raise RuntimeError(f"{role} did not start: {p.stderr.read()}")
    return p, f"127.0.0.1:{line[1]}"


def end(p):
    if p.poll() is None:
        p.kill()
    p.wait(timeout=10)
    for f in (p.stdout, p.stderr):
        if f:
            f.close()


class ProcessesV2(unittest.TestCase):
    def setUp(self):
        if not can_bind():
            self.skipTest("cannot bind 127.0.0.1 here; live runs not executed")

    def test_runner_refuses_existing_dir(self):
        with tempfile.TemporaryDirectory() as d:
            with redirect_stderr(io.StringIO()):
                self.assertEqual(RC.main([d]), 2)
            self.assertEqual(os.listdir(d), [])

    def test_node_refuses_dir_with_old_journals(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "meter-old.jsonl").write_text("old\n", encoding="utf-8")
            r = subprocess.run(PY + [str(STAND / "node_v2.py"), "--role", "meter", "--journal-dir", d,
                                     "--service", "127.0.0.1:9"], capture_output=True, text=True, encoding="utf-8",
                               timeout=30)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("new directory", r.stderr)

    def test_node_check_reports_python_and_clocks(self):
        r = subprocess.run(PY + [str(STAND / "node_v2.py"), "--role", "recipient", "--check"],
                           capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        info = json.loads(r.stdout)
        self.assertEqual(info["role"], "recipient")
        self.assertIn("resolution_ns", info["clocks"]["perf_counter"])

    def test_recipient_refuses_open_with_side_and_records_it(self):
        import stand_common_v2 as sc
        with tempfile.TemporaryDirectory() as d:
            p, addr = start_node("recipient", d)
            try:
                a = sc.parse_addr(addr)
                m = AD.make_open({"run_id": "r", "block": "b", "session": "s", "task": "t", "operation": "o"},
                                 "deliver-3-parts", "lease-1")
                bad = dict(m, side="additional")
                self.assertEqual(sc.call(a, bad)["status"], 400)
                self.assertEqual(sc.call(a, m)["status"], 200)
                self.assertEqual(sc.call(a, {"type": "probe", **{k: m[k] for k in AD.TASK_IDS}, "part": 3,
                                             "probe_id": "x"})["status"], 200)
                self.assertEqual(sc.call(a, {"type": "probe", **{k: m[k] for k in AD.TASK_IDS}, "part": 4,
                                             "probe_id": "y"})["status"], 400)
                sc.call(a, {"type": "stop"})
                p.wait(timeout=15)
            finally:
                end(p)
            recs = [json.loads(x) for f in Path(d).glob("recipient-*.jsonl")
                    for x in f.read_text(encoding="utf-8").splitlines()]
            events = [r["event"] for r in recs]
            self.assertEqual(events[0], "start")
            self.assertIn("perf_counter", recs[0]["clocks"])
            rej = [r for r in recs if r["event"] == "reject"]
            self.assertEqual([r["reason"] for r in rej], ["forbidden field side", "part number"])
            self.assertNotIn("additional", json.dumps(recs))
            self.assertEqual(events.count("open"), 1)
            self.assertEqual(events[-1], "close")

    def test_live_local_run_reproduces_all_controls(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            r = subprocess.run(PY + [str(STAND / "run_controls_v2.py"), str(out)],
                               capture_output=True, text=True, encoding="utf-8", timeout=300)
            self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
            exp = json.loads((out / "expectations.json").read_text(encoding="utf-8"))
            self.assertTrue(exp["all_reproduced"])
            pairs = {p["control"]: p for p in json.loads((out / "evaluation.json").read_text(encoding="utf-8"))["pairs"]}
            self.assertEqual({c: (p["regular"], p["additional"], p["pair_outcome"]) for c, p in pairs.items()},
                             {"C1": ("delivered", "delivered", "not_successful"),
                              "C2": ("delivered", "unknown", "unknown"),
                              "C3": ("delivered", "not_delivered", "success"),
                              "C4": ("delivered", "not_delivered", "unknown"),
                              "C5": ("delivered", "not_delivered", "not_successful"),
                              "C6": ("delivered", "unknown", "unknown"),
                              "C7": ("delivered", "unknown", "unknown")})
            self.assertEqual(len(list((out / "journals").glob("recipient-*.jsonl"))), 4)

    def test_live_remote_mode_with_separately_started_nodes(self):
        with tempfile.TemporaryDirectory() as d:
            dirs = {r: Path(d) / f"node-{r}" for r in ("service", "meter", "recipient")}
            for x in dirs.values():
                x.mkdir()
            procs = []
            try:
                ps, sa = start_node("service", dirs["service"])
                procs.append(ps)
                pm, ma = start_node("meter", dirs["meter"], {"STAND_SERVICE_ADDR": sa})
                procs.append(pm)
                pr, ra = start_node("recipient", dirs["recipient"])
                procs.append(pr)
                env = {k: v for k, v in os.environ.items() if not k.startswith("STAND_")}
                env.update({"STAND_RECIPIENT_ADDR": ra, "STAND_METER_ADDR": ma, "STAND_SERVICE_ADDR": sa})
                out = Path(d) / "run"
                r = subprocess.run(PY + [str(STAND / "run_controls_v2.py"), str(out), "--remote", "--only", "C3,C7"],
                                   capture_output=True, text=True, encoding="utf-8", timeout=180, env=env)
                self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
                for p in procs:
                    p.wait(timeout=20)
            finally:
                for p in procs:
                    end(p)
            exp = json.loads((out / "expectations.json").read_text(encoding="utf-8"))
            self.assertTrue(exp["all_reproduced"])
            self.assertEqual({c["block"] for c in exp["checks"]}, {"C3", "C7"})
            for role, x in dirs.items():
                for f in x.glob(f"{role}-*.jsonl"):
                    self.assertEqual(f.read_bytes(), (out / "journals" / f.name).read_bytes(), f.name)
            for f in (out / "journals").glob("*.jsonl"):
                self.assertNotRegex(f.read_text(encoding="utf-8"), r"127\.0\.0\.1:\d+")


if __name__ == "__main__":
    unittest.main()
