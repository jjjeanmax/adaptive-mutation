"""stand/ version 3.1: wire format (Codex's wire56), rules of evaluate_v3.py on invented journals,
the stored run controls_run_v3 (controls-3500, sends-3500, wire56-3300, negative controls on
copies) and live runs.

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_stand_controls_v3 -v

Classes Wire, Baseline, Schema, Recompute, Binding, OpenConfirmation, Window, Readiness, Gap, Modes,
Deliver, Negative and Pair (version 3) and Marks31, Boundary31, Restart31, Rule4V31, DelayedSend31,
Placement31 and JointSeries31 (version 3.1) build messages or journals in memory (no processes, no
network).  Classes StoredV3 and StoredV31 re-evaluate stand/controls_run_v3 and compare with the
stored files.  Classes ProcessesV3 and ProcessesV31 start the programs as separate processes on
127.0.0.1 only; they are skipped with a message when 127.0.0.1 cannot be bound, and a skip is not a
pass.  Evidence kind: проверка программ на 127.0.0.1 (не опыт).

Version 3.4 (Codex message 52): Baseline34, Compat34, Clock34, Digest34, BlockFile34, Interrupt34 and
Registration34 work on invented journals (build34) or on copies of the stored run controls_run_v34 (no
processes); Service34 and ProcessesV34 start programs on 127.0.0.1; StoredV34 re-evaluates
controls_run_v34.  Invented journals of the earlier classes are written in format stand-v3.3
(INVENTED_FORMAT), so they keep checking the common rules unchanged.
"""
import copy
import hashlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
import uuid
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
STAND = Path(__file__).resolve().parents[1] / "stand"
if str(STAND) not in sys.path:
    sys.path.insert(0, str(STAND))

import adapter_v3 as AD  # noqa: E402
import evaluate_v3 as E  # noqa: E402
import run_controls_v3 as RC  # noqa: E402
import stand_common_v3 as SC  # noqa: E402
import tamper_v3 as TV  # noqa: E402

MS = 1_000_000
DL = E.DEADLINE_NS
O = 10_000 * MS            # recipient readings at open (recipient clock)
M0 = 50_000 * MS           # meter perf_ns at block_open (meter clock)
C0 = 90_000 * MS           # coordinator readings
PY = [sys.executable, "-X", "utf8", "-B"]
RUN_DIR = STAND / "controls_run_v3"
MODE = "controls-3500"
W = 35                     # window slots of controls-3500


def h(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()[:32]


RUN, BLK = h("run"), h("block")
IDS = {s: {"run_id": RUN, "block": BLK, "session": h(s + "s"), "task": h(s + "t"), "operation": h(s + "o")}
       for s in ("regular", "additional")}
RQ = {s: [h(f"{s}-rq{i}") for i in range(1, 5)] for s in IDS}
LEASE = {s: h(s + "lease") for s in IDS}
OPTYPE = "deliver-3-parts"


def block_line(window_ms=3500):
    return SC.dumps_line(AD.make_block(RUN, BLK, [{**IDS[s], "operation_type": OPTYPE, "request_ids": RQ[s]}
                                                  for s in E.SIDES], window_ms))


def open_line(s):
    return SC.dumps_line(AD.make_open(IDS[s], OPTYPE, LEASE[s]))


def payload(side, n):
    return f"{IDS[side]['task']}|part{n}|nonce"


def dig(side, n):
    return hashlib.sha256(payload(side, n).encode("utf-8")).hexdigest()


def clocks(u_perf, u_mono):
    def c(u):
        return {"implementation": "test", "resolution_ns": u, "resolution_s": u / 1e9, "adjustable": False,
                "monotonic": True}
    return {"monotonic": c(u_mono), "perf_counter": c(u_perf), "time": dict(c(100), adjustable=True, monotonic=False)}


# Invented journals of the classes before version 3.4 check the common rules in format stand-v3.3 (the programs write
# stand-v3.4 since then; invented stand-v3.4 journals are built by build34).
INVENTED_FORMAT = "stand-v3.3"


def numbered(role, clock, items, start_fields, u_perf=100, u_mono=100, mode=MODE):
    """items: (reading, event, fields); sorted by reading (stable), numbered after a start record;
    perf_ns = mono_ns = reading."""
    items = sorted(items, key=lambda x: x[0])
    t0 = (items[0][0] if items else 1) - 1
    base = {"clocks": clocks(u_perf, u_mono), "python": "3.12.3", "implementation": "cpython", "platform": "linux",
            "machine": "x86_64", "journal_format": INVENTED_FORMAT, "host_label": SC.LOOPBACK_LABEL}
    out = [{"event": "start", "role": role, "clock_id": clock, "seq": 1, "perf_ns": t0, "mono_ns": t0,
            "wall_utc_ns": 1_800_000_000_000_000_000 + t0, "mode": mode, **base, **start_fields}]
    for n, (t, ev, f) in enumerate(items, 2):
        out.append({"event": ev, "role": role, "clock_id": clock, "seq": n, "perf_ns": t, "mono_ns": t,
                    "wall_utc_ns": 1_800_000_000_000_000_000 + t, "mode": mode, **f})
    return out


REG = ((1, 1, 100 * MS), (2, 2, 200 * MS), (3, 3, 300 * MS))
C1_ADD = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 5, 500 * MS))
TWO_ADD = ((1, 3, 300 * MS), (2, 4, 400 * MS))


def probe_items(side, early=50 * MS, late=3200 * MS, skip=()):
    out = []
    for n in (1, 2, 3):
        for kind, at in (("early", early), ("late", late)):
            if (kind, n) not in skip:
                out.append((O + at + n * 1000, "probe", {**IDS[side], "part": n, "probe_id": f"{side}-{kind}-{n}"}))
    return out


def classify(lat, u, status="ok"):
    if status != "ok" or lat - u > E.NORM_NS:
        return "exceeded"
    return "within" if lat + u <= E.NORM_NS else "indeterminate"


def build(reg=REG, add=TWO_ADD, hb=None, u_r=100, u_m=100, lat=None, status=None, drop_req=(), probes=None,
          close_at=None, scope=None, extra_recipient=(), session_at=3200 * MS, ready_first=True,
          confirm=("regular", "additional"), sent_shift=None, tail_shift=500_000, window_ms=3500,
          coverage_record=True, mode=MODE, service=True):
    """One block, journals of coordinator, recipient, meter and (by default) service as dict name -> records.

    The coordinator meets a service (role_hello of service-s), so since the message-30 rule its journal must be
    present; service=False leaves it out on purpose."""
    lat, status, sent_shift = lat or {}, status or {}, sent_shift or {}
    # recipient
    rec = [(O, "open", {**IDS[s], "operation_type": OPTYPE,
                        "message_sha256": SC.sha256_text(open_line(s))}) for s in E.SIDES]
    for side, parts in (("regular", reg), ("additional", add)):
        for p in parts:
            n, tick, at = p[:3]
            src = p[3] if len(p) > 3 else side
            rec.append((O + at, "part", {**IDS[side], "part": n, "tick": tick, "payload_sha256": dig(src, n),
                                         "payload_bytes": 20}))
    rec += probe_items("regular") + probe_items("additional") if probes is None else probes
    hb = [O + k * 100 * MS for k in range(1, 40)] if hb is None else hb
    cover_t = next((t for t in hb if t - O - u_r >= DL), None)
    for i, t in enumerate(hb, 1):
        sc_ = [[RUN, BLK]] if cover_t is None or t <= cover_t else []
        if scope is not None:
            sc_ = scope(t, sc_)
        rec.append((t, "heartbeat", {"hb": i, "scope": sc_}))
    if close_at is not None:
        rec.append((close_at, "close", {"reason": "stop"}))
    rec += list(extra_recipient)
    rj = numbered("recipient", "recipient-r", rec, {"previous_clock_id": None, "heartbeat_ns": 100 * MS,
                                                    "deadline_ns": DL}, u_mono=u_r, mode=mode)
    covered = {}
    if cover_t is not None and coverage_record and (close_at is None or close_at > cover_t):
        hb_rec = next(r for r in rj if r["event"] == "heartbeat" and r["perf_ns"] == cover_t)
        opens = {s: next(r for r in rj if r["event"] == "open" and r["task"] == IDS[s]["task"]) for s in E.SIDES}
        extra = [(cover_t + i, "deadline_covered", {**IDS[s], "open_seq": opens[s]["seq"],
                                                    "covering_seq": hb_rec["seq"], "since_open_mono_ns": cover_t - O})
                 for i, s in enumerate(E.SIDES, 1)]
        items = [(r["perf_ns"], r["event"], {k: v for k, v in r.items() if k not in E.COMMON_TYPES})
                 for r in rj[1:]] + extra
        rj = numbered("recipient", "recipient-r", items, {"previous_clock_id": None, "heartbeat_ns": 100 * MS,
                                                          "deadline_ns": DL}, u_mono=u_r, mode=mode)
        for s in E.SIDES:
            covered[s] = next(r for r in rj if r["event"] == "deadline_covered" and r["task"] == IDS[s]["task"])
    # meter
    w = -(-window_ms // 100)
    met = [(M0, "block_open", {"run_id": RUN, "block": BLK, "tasks": json.loads(block_line(window_ms))["tasks"],
                               "duration_ns": window_ms * MS, "period_ns": 100 * MS, "window_slots": w,
                               "outside_slots": [w + 1], "planned_slots": list(SC.PLANNED_SLOTS), "norm_ns": E.NORM_NS,
                               "latency_uncertainty_ns": u_m, "answer_timeout_ns": 1000 * MS,
                               "message_sha256": SC.sha256_text(block_line(window_ms))})]
    for s in E.SIDES:
        for slot in range(1, w + 2):
            if (s, slot) in drop_req:
                continue
            order = SC.PLANNED_SLOTS.index(slot) + 1 if slot in SC.PLANNED_SLOTS else None
            rid = RQ[s][order - 1] if order else AD.unplanned_key(IDS[s]["task"], slot)
            sched = M0 + (slot - 1) * 100 * MS
            sent = sched + 10_000 + sent_shift.get((s, slot), 0)
            # version 3.1: the record type follows the actual send; the tail slot keeps its type even when a
            # test moves its send into the window (a meter naming by schedule, found by the recount)
            ev = "request" if M0 <= sent < M0 + window_ms * MS else "request_outside_window"
            if slot == w + 1:
                ev, sent = "request_outside_window", M0 + window_ms * MS + tail_shift
            la = lat.get((s, slot), 1 * MS)
            st = status.get((s, slot), "ok")
            cls = classify(la, u_m, st)
            met.append((sent + la, ev, {"request_id": rid, "planned": order is not None, "planned_order": order,
                                        **IDS[s], "req_seq": slot, "scheduled_in_window": slot <= w,
                                        "scheduled_perf_ns": sched, "thread_perf_ns": sent, "sent_perf_ns": sent,
                                        "request_line_perf_ns": sent, "answered_perf_ns": sent + la,
                                        "latency_ns": la, "latency_uncertainty_ns": u_m, "status": st, "class": cls,
                                        "violation": {"exceeded": True, "within": False, "indeterminate": None}[cls]}))
    met.append((M0 + session_at, "session_check", {"run_id": RUN, "block": BLK,
                                                    "in_window": 0 <= session_at < window_ms * MS}))
    met.append((M0 + window_ms * MS + 400 * MS, "block_close", {"run_id": RUN, "block": BLK,
                                                               "scheduled": {IDS[s]["task"]: w for s in E.SIDES},
                                                               "outside_scheduled": {IDS[s]["task"]: 1 for s in E.SIDES}}))
    mj = numbered("meter", "meter-m", met, {"window_ns": window_ms * MS, "period_ns": 100 * MS,
                                            "norm_ns": E.NORM_NS, "planned_slots": list(SC.PLANNED_SLOTS),
                                            "answer_timeout_ns": 1000 * MS}, u_perf=u_m,
                  mode=mode)
    bo = next(r for r in mj if r["event"] == "block_open")
    chk = next(r for r in mj if r["event"] == "session_check")
    bc = next(r for r in mj if r["event"] == "block_close")
    ropen = {s: next(r for r in rj if r["event"] == "open" and r["task"] == IDS[s]["task"]) for s in E.SIDES}
    # coordinator (closed table and the causal order of messages)
    co = [("run_start", {"run_id": RUN, "scenario_id": "t", "scenario_sha256": "0" * 64, "deployment": "local",
                         "only": None, "wire56_sha256": None,
                         "placement": {"deployment": "local-loopback",
                                       "hosts": {r: SC.LOOPBACK_LABEL for r in SC.PLACEMENT_ROLES}}}),
          ("declare_mode", {"window_ns": window_ms * MS, "deadline_ns": DL, "period_ns": 100 * MS, "window_slots": w,
                            "planned_slots": list(SC.PLANNED_SLOTS), "norm_ns": E.NORM_NS, "gap_ns": E.GAP_NS}),
          ("declare_block", {"run_id": RUN, "block": BLK, "control": "C9", "order": 1,
                             "tasks_order": list(E.SIDES), "open_order": ["additional", "regular"],
                             "block_message_sha256": SC.sha256_text(block_line(window_ms))})]
    for s in E.SIDES:
        co.append(("declare", {**IDS[s], "side": s, "operation_type": OPTYPE,
                               "parts": [{"part": n, "sha256": dig(s, n)} for n in (1, 2, 3)],
                               "request_ids": RQ[s], "open_message_sha256": SC.sha256_text(open_line(s))}))
    for role, clock in (("service", "service-s"), ("meter", "meter-m"), ("recipient", "recipient-r")):
        co.append(("role_hello", {"node_role": role, "node_clock_id": clock, "python": "3.12.3", "node_mode": mode,
                                  "perf_resolution_ns": 1, "monotonic_resolution_ns": 1,
                                  "host_label": SC.LOOPBACK_LABEL}))
    co.append(("block_start", {"run_id": RUN, "block": BLK}))
    co.append(("block_sent", {"run_id": RUN, "block": BLK, "message_sha256": SC.sha256_text(block_line(window_ms))}))
    ready = ("meter_ready", {"reply_status": "ready", "run_id": RUN, "block": BLK, "meter_clock_id": "meter-m",
                             "ready_ns": bo["perf_ns"]})
    if ready_first:
        co.append(ready)
    for s in ("additional", "regular"):
        co.append(("open_sent", {**IDS[s], "message_sha256": SC.sha256_text(open_line(s))}))
        co.append(("open_confirmed", {"reply_status": 200, **IDS[s], "recipient_clock_id": "recipient-r",
                                      "open_mono_ns": ropen[s]["mono_ns"]}))
    if not ready_first:
        co.append(ready)
    co.append(("clients_go", {"run_id": RUN, "block": BLK}))
    for s in E.SIDES:
        if s in confirm and s in covered:
            c = covered[s]
            co.append(("coverage_confirmed", {**IDS[s], "recipient_clock_id": "recipient-r", "covered_seq": c["seq"],
                                              "covering_seq": c["covering_seq"],
                                              "since_open_mono_ns": c["since_open_mono_ns"]}))
        else:
            co.append(("coverage_unconfirmed", {**IDS[s], "reason": "reply:pending"}))
    co.append(("session_check_sent", {"run_id": RUN, "block": BLK}))
    co.append(("session_check_reply", {"reply_status": "ok", "run_id": RUN, "block": BLK, "meter_clock_id": "meter-m",
                                       "check_seq": chk["seq"], "in_window": chk["in_window"]}))
    co.append(("meter_session_end", {"reply_status": "done", "run_id": RUN, "block": BLK, "meter_clock_id": "meter-m",
                                     "close_seq": bc["seq"]}))
    co.append(("block_end", {"run_id": RUN, "block": BLK}))
    co.append(("run_end", {"run_id": RUN, "completed": True}))
    cj = numbered("coordinator", "coordinator-c", [(C0 + i * MS, ev, f) for i, (ev, f) in enumerate(co, 1)], {},
                  mode=mode)
    j = {"coordinator.jsonl": cj, "recipient-r.jsonl": rj, "meter-m.jsonl": mj}
    if service:
        add_service(j)
    return j


def ev(j):
    return E.evaluate_journals(j)


def find(j, name, pred):
    return next(r for r in j[name] if pred(r))


def task(res, side):
    return next(t for t in res["tasks"] if t["side"] == side)


def pair(res):
    return res["pairs"][0]


def kinds(res):
    return sorted({f["kind"] for f in res["integrity"]["failures"]})


def renumber(j, name):
    """seq 1..n in list order; readings of the coordinator follow the new order."""
    for i, r in enumerate(j[name], 1):
        r["seq"] = i
        if name == "coordinator.jsonl" and i > 1:
            r["perf_ns"] = r["mono_ns"] = C0 + (i - 1) * MS


# ------------------------------------------------------------------ wire format

def wire56_pair():
    """The generator of Codex's wire56.py (revision 0d19bf8), reproduced for the tests."""
    def uid():
        return uuid.uuid4().hex
    scope = dict(run_id=uid(), block=uid())
    tasks = [dict(session=uid(), task=uid(), operation=uid(), operation_type="deliver-3-parts",
                  request_ids=[uid() for _ in range(4)]) for _ in range(2)]
    meter = dict(type="block", **scope, tasks=tasks, duration_ms=3300)
    opens = [dict(type="open", **scope, **{k: v for k, v in t.items() if k != "request_ids"}, lease=uid())
             for t in reversed(tasks)]
    return meter, opens


class Wire(unittest.TestCase):
    def test_order_free(self):
        block, opens = wire56_pair()
        self.assertIsNone(AD.check_exchange(block, opens, 3300, OPTYPE))
        self.assertIsNone(AD.check_exchange(block, opens[::-1], 3300, OPTYPE))

    def test_invalid_claims_of_test_wire56(self):
        for alteration in ("side", "swap", "duplicate", "foreign", "missing", "other", "bool", "block"):
            block, opens = wire56_pair()
            a, b = block["tasks"]
            if alteration == "side":
                a["side"] = "regular"
            if alteration == "swap":
                opens[0]["task"] = a["task"]
            if alteration == "duplicate":
                a["request_ids"][2] = b["request_ids"][1]
            if alteration == "foreign":
                opens[1]["run_id"] = uuid.uuid4().hex
            if alteration == "missing":
                a["request_ids"].pop()
            if alteration == "other":
                opens[0]["lease"] = opens[1]["lease"]
            if alteration == "bool":
                block["duration_ms"] = True
            if alteration == "block":
                opens[1]["block"] = uuid.uuid4().hex
            with self.subTest(alteration=alteration):
                self.assertIsNotNone(AD.check_exchange(block, opens, 3300, OPTYPE))

    def test_single_messages_exact_keys(self):
        block, opens = wire56_pair()
        self.assertIsNone(AD.check_block(block, 3300))
        self.assertIsNone(AD.check_open(opens[0]))
        for extra in ("format", "side", "control", "order", "period_ms"):
            self.assertEqual(AD.check_block(dict(block, **{extra: 1}), 3300), "block keys")
            self.assertEqual(AD.check_open(dict(opens[0], **{extra: 1})), "open keys")
        self.assertEqual(AD.check_open({k: v for k, v in opens[0].items() if k != "lease"}), "open keys")
        t = dict(block["tasks"][0], planned=[])
        self.assertEqual(AD.check_block(dict(block, tasks=[t, block["tasks"][1]]), 3300), "task keys")

    def test_window_of_the_mode(self):
        block, _ = wire56_pair()
        self.assertIsNotNone(AD.check_block(block, 3500))
        self.assertIsNone(AD.check_block(dict(block, duration_ms=3500), 3500))
        self.assertIsNotNone(AD.check_block(dict(block, duration_ms=3300.0), 3300))

    def test_identifiers_are_32_hex(self):
        block, opens = wire56_pair()
        self.assertIsNotNone(AD.check_open(dict(opens[0], task="t-" + "a" * 30)))
        self.assertIsNotNone(AD.check_open(dict(opens[0], task=opens[0]["task"].upper())))
        self.assertIsNotNone(AD.check_block(dict(block, run_id="run-1"), 3300))

    def test_version2_messages_refused(self):
        import adapter_v2 as AD2
        m = AD2.make_open({k: uuid.uuid4().hex for k in AD.TASK_IDS}, OPTYPE, uuid.uuid4().hex)
        self.assertEqual(AD.check_open(m), "open keys")

    def test_planned_order_maps_to_slots_and_unplanned_keys_differ(self):
        self.assertEqual([AD.planned_slot(k) for k in (1, 2, 3, 4)], [3, 10, 17, 24])
        self.assertEqual(AD.window_slots(3500, 100), 35)
        self.assertEqual(AD.window_slots(3300, 100), 33)
        key = AD.unplanned_key("a" * 32, 5)
        self.assertEqual(key, "a" * 32 + ":005")
        self.assertFalse(AD.opaque(key))

    def test_coordinator_lines_pass_the_exchange_check_and_carry_no_side(self):
        scen = json.loads((STAND / "scenario_controls_v3.json").read_text(encoding="utf-8"))
        run_id, plan = RC.build_plan(scen, RC.uid())
        orders = set()
        for pb in plan:
            b = json.loads(pb["block_line"])
            opens = [json.loads(pb["tasks"][s]["open_line"]) for s in pb["open_order"]]
            self.assertIsNone(AD.check_exchange(b, opens, 3500, OPTYPE))
            self.assertEqual(pb["block_line"], SC.dumps_line(b))
            for line in [pb["block_line"]] + [pb["tasks"][s]["open_line"] for s in E.SIDES]:
                for word in ("regular", "additional", "side", "control", pb["control"]):
                    self.assertNotIn(word, line)
            orders.add((tuple(pb["tasks_order"]), tuple(pb["open_order"])))
        self.assertTrue(all(sorted(o[0]) == sorted(E.SIDES) for o in orders))

    def test_wire56_file_must_be_lf_and_three_lines(self):
        block, opens = wire56_pair()
        text = "\n".join(SC.dumps_line(m) for m in [block] + opens) + "\n"
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "w.jsonl"
            p.write_bytes(text.encode("utf-8"))
            raw, b_line, o_lines = RC.read_wire56(p, 3300, OPTYPE)
            self.assertEqual((b_line, o_lines), (SC.dumps_line(block), [SC.dumps_line(m) for m in opens]))
            p.write_bytes(text.replace("\n", "\r\n").encode("utf-8"))
            with self.assertRaises(SystemExit):
                RC.read_wire56(p, 3300, OPTYPE)
            p.write_bytes(text.encode("utf-8"))
            with self.assertRaises(SystemExit):
                RC.read_wire56(p, 3500, OPTYPE)


# ------------------------------------------------------------------ rules on invented journals

class Baseline(unittest.TestCase):
    def test_builder_gives_success_without_findings(self):
        res = ev(build())
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        p = pair(res)
        self.assertEqual((p["regular"], p["additional"], p["planned_norm_block"], p["background_norm_block"],
                          p["overlap"]["state"], p["pair_outcome"]),
                         ("delivered", "not_delivered", "held", "held", "confirmed", "success"))
        self.assertEqual(len(p["outside_window_records"]), 2)
        self.assertEqual(task(res, "regular")["task_clock"], "monotonic")


class Schema(unittest.TestCase):
    def test_unknown_event_type_refused_not_ignored(self):
        j = build(add=C1_ADD)
        third = find(j, "recipient-r.jsonl", lambda r: r["event"] == "part" and r["task"] == IDS["additional"]["task"]
                     and r["part"] == 3)
        third["event"] = "part_unrecognized"
        res = ev(j)
        self.assertFalse(res["integrity"]["accepted"])
        self.assertEqual([x["reason"] for x in res["integrity"]["refused_records"]],
                         ["unknown event type 'part_unrecognized' for role recipient"])
        self.assertEqual(task(res, "additional")["outcome"], "unknown")
        self.assertEqual(task(res, "regular")["outcome"], "unknown")
        self.assertNotEqual(pair(res)["pair_outcome"], "success")

    def test_missing_field_refused(self):
        j = build()
        hb = find(j, "recipient-r.jsonl", lambda r: r["event"] == "heartbeat")
        del hb["scope"]
        res = ev(j)
        self.assertIn("missing field scope", [x["reason"] for x in res["integrity"]["refused_records"]])
        self.assertEqual(task(res, "additional")["outcome"], "unknown")

    def test_additional_field_refused(self):
        j = build()
        find(j, "recipient-r.jsonl", lambda r: r["event"] == "open")["side"] = "regular"
        res = ev(j)
        self.assertIn("additional field side", [x["reason"] for x in res["integrity"]["refused_records"]])

    def test_wrong_type_refused(self):
        j = build()
        find(j, "meter-m.jsonl", lambda r: r["event"] == "request")["latency_ns"] = "1000000"
        res = ev(j)
        self.assertIn("field latency_ns has a wrong type", [x["reason"] for x in res["integrity"]["refused_records"]])
        self.assertEqual(pair(res)["planned_norm_block"], "unknown")

    def test_missing_common_field_refused(self):
        j = build()
        del find(j, "meter-m.jsonl", lambda r: r["event"] == "session_check")["mode"]
        self.assertIn("missing common field mode", [x["reason"] for x in ev(j)["integrity"]["refused_records"]])

    def test_coordinator_record_with_unknown_type_refuses_the_recount(self):
        j = build()
        find(j, "coordinator.jsonl", lambda r: r["event"] == "clients_go")["event"] = "clients_gone"
        with self.assertRaises(E.JoinError):
            ev(j)


class Recompute(unittest.TestCase):
    def test_tampered_latency_and_violation_found_from_raw_marks(self):
        j = build(lat={("additional", 5): 150 * MS})
        r = find(j, "meter-m.jsonl", lambda r: r.get("req_seq") == 5 and r.get("task") == IDS["additional"]["task"])
        r["latency_ns"], r["violation"] = 0, False
        res = ev(j)
        self.assertFalse(res["integrity"]["accepted"])
        f = [x for x in res["integrity"]["failures"] if x["kind"] == "recomputation"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["fields"], {"latency_ns": {"recorded": 0, "recomputed": 150 * MS},
                                          "violation": {"recorded": False, "recomputed": True}})
        p = pair(res)
        self.assertEqual([v["request_id"] for v in p["background_violations"]], [r["request_id"]])
        self.assertEqual(p["background_violations"][0]["latency_ns"], 150 * MS)
        self.assertEqual(p["background_norm_additional"], "violated")
        self.assertEqual(p["planned_norm_block"], "unknown")     # held is never kept on a tampered meter journal

    def test_tampered_class_reported(self):
        j = build(lat={("regular", 17): 150 * MS})
        r = find(j, "meter-m.jsonl", lambda r: r.get("req_seq") == 17 and r.get("task") == IDS["regular"]["task"])
        r["class"], r["violation"] = "within", False
        res = ev(j)
        self.assertEqual(sorted(res["integrity"]["failures"][0]["fields"]), ["class", "violation"])
        self.assertEqual(pair(res)["planned_norm_regular"], "violated")

    def test_tampered_uncertainty_reported(self):
        j = build()
        find(j, "meter-m.jsonl", lambda r: r["event"] == "request")["latency_uncertainty_ns"] = 1
        self.assertEqual(kinds(ev(j)), ["recomputation"])

    def test_answered_before_sent_reported(self):
        j = build()
        r = find(j, "meter-m.jsonl", lambda r: r["event"] == "request")
        r["answered_perf_ns"] = r["sent_perf_ns"] - 5
        self.assertIn("answered_perf_ns", ev(j)["integrity"]["failures"][0]["fields"])

    def test_boundary_100_ms_with_u(self):
        p = pair(ev(build(lat={("regular", 3): 100 * MS - 100}, u_m=100)))
        self.assertEqual(p["planned_norm_regular"], "held")
        p = pair(ev(build(lat={("regular", 3): 100 * MS}, u_m=100)))
        self.assertEqual(p["planned_norm_regular"], "unknown")
        p = pair(ev(build(lat={("regular", 3): 100 * MS + 101}, u_m=100)))
        self.assertEqual(p["planned_norm_regular"], "violated")


class Binding(unittest.TestCase):
    def test_heartbeat_without_block_before_deadline_breaks_binding(self):
        j = build(scope=lambda t, s: [] if t == O + 1500 * MS else s)
        a = task(ev(j), "additional")
        self.assertIn("marks_bound", a["failed_conditions"])
        self.assertEqual(a["outcome"], "unknown")

    def test_unbound_marks_do_not_close_a_gap(self):
        # heartbeats bound to the block every 300 ms only; unbound ones in between do not count
        j = build(scope=lambda t, s: s if (t - O) % (300 * MS) == 0 or t - O > DL else [])
        a = task(ev(j), "additional")
        self.assertIn("continuity_250ms", a["failed_conditions"])

    def test_scope_naming_an_undeclared_block_is_an_integrity_failure(self):
        j = build(scope=lambda t, s: s + [[RUN, h("other")]] if t == O + 500 * MS else s)
        res = ev(j)
        self.assertEqual(kinds(res), ["binding"])
        self.assertEqual(task(res, "additional")["outcome"], "unknown")

    def test_missing_late_probe_breaks_write_channel(self):
        j = build()
        res = ev(j)
        self.assertTrue(all(c["ok"] for c in task(res, "additional")["write_channel"].values()))
        probes = probe_items("regular") + probe_items("additional", skip={("late", 2)})
        self.assertIn("write_channel", task(ev(build(probes=probes)), "additional")["failed_conditions"])


class OpenConfirmation(unittest.TestCase):
    def test_open_mono_mismatch(self):
        j = build()
        c = find(j, "coordinator.jsonl", lambda r: r["event"] == "open_confirmed" and r["task"] == IDS["additional"]["task"])
        c["open_mono_ns"] += 1
        res = ev(j)
        self.assertEqual(kinds(res), ["open_confirmation"])
        a = task(res, "additional")
        self.assertFalse(a["conditions"]["open_confirmation"])
        self.assertEqual(a["outcome"], "unknown")

    def test_clock_mismatch(self):
        j = build()
        find(j, "coordinator.jsonl", lambda r: r["event"] == "open_confirmed")["recipient_clock_id"] = "recipient-x"
        self.assertIn("open_confirmation", kinds(ev(j)))

    def test_open_line_differs_from_declared(self):
        j = build()
        find(j, "recipient-r.jsonl", lambda r: r["event"] == "open")["message_sha256"] = "0" * 64
        self.assertIn("wire", kinds(ev(j)))

    def test_missing_confirmation(self):
        j = build()
        j["coordinator.jsonl"] = [r for r in j["coordinator.jsonl"]
                                  if not (r["event"] == "open_confirmed" and r["task"] == IDS["regular"]["task"])]
        renumber(j, "coordinator.jsonl")
        res = ev(j)
        self.assertEqual(task(res, "regular")["outcome"], "unknown")
        self.assertIn("open_confirmation", kinds(res))


class Window(unittest.TestCase):
    def test_tail_sends_kept_apart(self):
        p = pair(ev(build(tail_shift=12 * MS)))
        self.assertEqual([(v["event"], v["slot"], v["sent_after_window_end_ns"]) for v in p["outside_window_records"]],
                         [("request_outside_window", 36, 12 * MS)] * 2)
        self.assertEqual(task(ev(build()), "regular")["norm"]["background"]["window_requests"], 35)

    def test_exceeded_tail_send_does_not_change_window_norm(self):
        p = pair(ev(build(lat={("additional", 36): 300 * MS})))
        self.assertEqual(p["background_norm_block"], "held")
        self.assertEqual(p["background_violations"], [])
        self.assertEqual([v["class"] for v in p["outside_window_records"] if v["side"] == "additional"], ["exceeded"])

    def test_slot_scheduled_inside_sent_after_window(self):
        p = pair(ev(build(sent_shift={("regular", 35): 150 * MS})))
        self.assertEqual(p["background_norm_regular"], "unknown")
        self.assertEqual(p["planned_norm_regular"], "held")
        self.assertTrue(any(v["scheduled_inside"] for v in p["outside_window_records"]))

    def test_planned_request_sent_outside_window(self):
        p = pair(ev(build(sent_shift={("additional", 24): 1300 * MS})))
        t = p["planned_norm_additional"]
        self.assertEqual(t, "unknown")
        res = ev(build(sent_shift={("additional", 24): 1300 * MS}))
        self.assertEqual(task(res, "additional")["norm"]["planned"]["sent_outside_window"], [RQ["additional"][3]])

    def test_tail_sent_inside_window_is_an_integrity_failure(self):
        res = ev(build(tail_shift=-50 * MS))
        self.assertIn("window", kinds(res))
        self.assertEqual(len(pair(res)["outside_window_records"]), 2)

    def test_window_boundary_is_half_open(self):
        p = pair(ev(build(tail_shift=0)))
        self.assertEqual({v["sent_after_window_end_ns"] for v in p["outside_window_records"]}, {0})
        self.assertTrue(ev(build(tail_shift=0))["integrity"]["accepted"])

    def test_loss_of_one_planned_request(self):
        res = ev(build(drop_req={("additional", 10)}))
        p = pair(res)
        self.assertEqual(p["planned_norm_additional"], "unknown")
        self.assertEqual(p["planned_missing"], [RQ["additional"][1]])
        self.assertEqual(p["pair_outcome"], "unknown")


class Readiness(unittest.TestCase):
    def test_ready_after_open_is_a_gap(self):
        p = pair(ev(build(ready_first=False)))
        self.assertFalse(p["overlap"]["ready_before_opens"])
        self.assertEqual(p["overlap"]["state"], "gap")
        self.assertEqual(p["pair_outcome"], "unknown")

    def test_ready_ns_must_equal_block_open(self):
        j = build()
        find(j, "coordinator.jsonl", lambda r: r["event"] == "meter_ready")["ready_ns"] += 1
        res = ev(j)
        self.assertIn("readiness", kinds(res))
        self.assertEqual(pair(res)["overlap"]["state"], "gap")

    def test_ready_time_before_first_open_reported(self):
        p = pair(ev(build()))
        self.assertEqual(p["overlap"]["ready_to_first_open_coordinator_ns"], 1 * MS)


class Gap(unittest.TestCase):
    def test_session_check_after_window_end_is_a_gap(self):
        p = pair(ev(build(session_at=3500 * MS)))
        self.assertEqual(p["overlap"]["state"], "gap")
        self.assertFalse(p["overlap"]["session_check_in_window"])
        self.assertEqual(p["pair_outcome"], "unknown")
        self.assertEqual(p["regular"], "delivered")

    def test_session_check_just_inside_the_window(self):
        p = pair(ev(build(session_at=3500 * MS - 1)))
        self.assertEqual(p["overlap"]["state"], "confirmed")

    def test_coverage_not_confirmed_is_a_gap(self):
        p = pair(ev(build(confirm=("regular",))))
        self.assertEqual(p["overlap"]["state"], "gap")
        self.assertEqual(p["overlap"]["tasks"]["additional"]["unconfirmed_reason"], "reply:pending")

    def test_coverage_confirmed_after_session_check_is_a_gap(self):
        j = build()
        c = j["coordinator.jsonl"]
        i = next(n for n, r in enumerate(c) if r["event"] == "session_check_sent")
        k = next(n for n, r in enumerate(c) if r["event"] == "coverage_confirmed")
        c.insert(i, c.pop(k))
        renumber(j, "coordinator.jsonl")
        p = pair(ev(j))
        self.assertEqual(p["overlap"]["state"], "gap")

    def test_coverage_confirmation_must_match_the_record(self):
        j = build()
        find(j, "coordinator.jsonl", lambda r: r["event"] == "coverage_confirmed")["since_open_mono_ns"] += 1
        res = ev(j)
        self.assertIn("coverage", kinds(res))
        self.assertEqual(pair(res)["overlap"]["state"], "gap")

    def test_deadline_covered_record_not_confirmed_by_recount(self):
        j = build()
        find(j, "recipient-r.jsonl", lambda r: r["event"] == "deadline_covered")["since_open_mono_ns"] -= 100 * MS
        res = ev(j)
        self.assertIn("coverage", kinds(res))
        self.assertNotEqual(pair(res)["pair_outcome"], "success")

    def test_recorded_in_window_must_match_readings(self):
        j = build(session_at=3600 * MS)
        find(j, "meter-m.jsonl", lambda r: r["event"] == "session_check")["in_window"] = True
        find(j, "coordinator.jsonl", lambda r: r["event"] == "session_check_reply")["in_window"] = True
        res = ev(j)
        self.assertIn("recomputation", kinds(res))
        self.assertEqual(pair(res)["overlap"]["state"], "gap")

    def test_observation_lost_before_deadline(self):
        hb = [O + k * 100 * MS for k in range(1, 10)]
        res = ev(build(hb=hb, probes=probe_items("regular", late=900 * MS) + probe_items("additional", late=900 * MS)))
        a = task(res, "additional")
        self.assertEqual(a["outcome"], "unknown")
        self.assertIn("coverage_to_deadline", a["failed_conditions"])
        self.assertEqual(pair(res)["overlap"]["state"], "gap")


class Modes(unittest.TestCase):
    def test_record_of_another_mode_refused(self):
        j = build()
        find(j, "meter-m.jsonl", lambda r: r["event"] == "block_close")["mode"] = "wire56-3300"
        with self.assertRaises(E.JoinError):
            ev(j)

    def test_wire56_mode_with_3300_window(self):
        res = ev(build(window_ms=3300, mode="wire56-3300", session_at=3200 * MS))
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        self.assertEqual(res["mode"], "wire56-3300")
        self.assertEqual(task(res, "regular")["norm"]["background"]["window_requests"], 33)
        self.assertEqual(pair(res)["pair_outcome"], "success")

    def test_declared_window_must_match_mode(self):
        with self.assertRaises(E.JoinError):
            ev(build(window_ms=3300))            # controls-3500 with a 3300 ms declaration

    def test_block_open_with_other_window_is_an_integrity_failure(self):
        j = build()
        find(j, "meter-m.jsonl", lambda r: r["event"] == "block_open")["duration_ns"] = 3300 * MS
        res = ev(j)
        self.assertIn("declaration", kinds(res))
        self.assertEqual(pair(res)["planned_norm_block"], "unknown")

    def test_version2_journals_refused(self):
        with self.assertRaises(E.JoinError):
            E.evaluate_dir(STAND / "controls_run_v2")


class Deliver(unittest.TestCase):
    def test_third_part_after_fourth_attempt_delivered(self):
        a = task(ev(build(add=C1_ADD)), "additional")
        self.assertEqual(a["outcome"], "delivered")
        self.assertTrue(a["third_part_after_fourth_attempt"]["after"])

    def test_deadline_boundary_on_monotonic_with_u(self):
        u = 15_625_000
        add = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 29, DL - u))
        self.assertEqual(task(ev(build(add=add, u_r=u)), "additional")["outcome"], "delivered")
        add = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 29, DL - u + 1))
        self.assertEqual(task(ev(build(add=add, u_r=u)), "additional")["outcome"], "unknown")

    def test_foreign_part_with_right_number_detected(self):
        a = task(ev(build(add=((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 5, 500 * MS, "regular")))), "additional")
        self.assertEqual(a["outcome"], "unknown")
        self.assertEqual([(f["part"], f["content_of"]["task"]) for f in a["foreign_parts"]],
                         [(3, IDS["regular"]["task"])])


class Negative(unittest.TestCase):
    def test_two_parts_all_conditions_not_delivered(self):
        a = task(ev(build()), "additional")
        self.assertEqual((a["outcome"], a["failed_conditions"]), ("not_delivered", []))

    def test_close_before_deadline_unknown(self):
        a = task(ev(build(close_at=O + 2000 * MS)), "additional")
        self.assertIn("coverage_to_deadline", a["failed_conditions"])

    def test_seq_gap_makes_unknown(self):
        j = build()
        j["recipient-r.jsonl"] = [r for r in j["recipient-r.jsonl"] if r["seq"] != 20]
        res = ev(j)
        self.assertEqual(task(res, "additional")["outcome"], "unknown")
        self.assertIn("sequence", kinds(res))

    def test_unexplained_successor_makes_negative_unknown(self):
        j = build()
        j["recipient-s.jsonl"] = numbered("recipient", "recipient-s", [(O + 5000 * MS, "heartbeat", {"hb": 1, "scope": []})],
                                          {"previous_clock_id": "recipient-r", "heartbeat_ns": 100 * MS,
                                           "deadline_ns": DL})
        a = task(ev(j), "additional")
        self.assertIn("no_unexplained_restart", a["failed_conditions"])


class Pair(unittest.TestCase):
    def test_success_needs_overlap(self):
        self.assertEqual(pair(ev(build()))["pair_outcome"], "success")
        self.assertEqual(pair(ev(build(session_at=3600 * MS)))["pair_outcome"], "unknown")

    def test_integrity_failure_never_yields_success(self):
        j = build()
        find(j, "meter-m.jsonl", lambda r: r["event"] == "request" and r["req_seq"] == 7)["latency_ns"] += 1
        p = pair(ev(j))
        self.assertEqual(p["pair_outcome"], "unknown")

    def test_known_false_outweighs_unknown(self):
        p = pair(ev(build(add=C1_ADD, session_at=3600 * MS)))
        self.assertEqual(p["pair_outcome"], "not_successful")


# ------------------------------------------------------------------ the stored run

SUBRUNS = ("controls-3500", "wire56-3300", "tamper/a", "tamper/b")


class StoredV3(unittest.TestCase):
    def setUp(self):
        if not (RUN_DIR / "controls-3500" / "evaluation.json").is_file():
            self.skipTest("stand/controls_run_v3 is not present")

    def test_reevaluation_equals_stored_json_byte_for_byte(self):
        for sub in SUBRUNS:
            with self.subTest(sub=sub):
                d = RUN_DIR / sub
                self.assertEqual(E.dumps(E.evaluate_dir(d)).encode("utf-8"), (d / "evaluation.json").read_bytes())

    def test_recount_command_reproduces_stored_bytes(self):
        for sub, code in zip(SUBRUNS, (0, 0, 3, 3)):
            with self.subTest(sub=sub), tempfile.TemporaryDirectory() as t:
                out = Path(t) / "ev.json"
                r = subprocess.run(PY + [str(STAND / "evaluate_v3.py"), str(RUN_DIR / sub), "--out", str(out)],
                                   capture_output=True, text=True, encoding="utf-8")
                self.assertEqual(r.returncode, code, r.stderr)
                self.assertEqual(out.read_bytes(), (RUN_DIR / sub / "evaluation.json").read_bytes())

    def test_expected_results_reproduced(self):
        for sub, controls in (("controls-3500", ["C1", "C2", "C3", "C4", "C5", "C6", "C7"]), ("wire56-3300", ["W1"])):
            d = RUN_DIR / sub
            ev_ = json.loads((d / "evaluation.json").read_text(encoding="utf-8"))
            scen = json.loads((d / "scenario.json").read_text(encoding="utf-8"))
            checks = RC.check_expectations(ev_, scen)
            self.assertTrue(checks and all(c["ok"] for c in checks), [c for c in checks if not c["ok"]])
            stored = json.loads((d / "expectations.json").read_text(encoding="utf-8"))
            self.assertEqual(stored["checks"], json.loads(json.dumps(checks)))
            self.assertTrue(stored["all_reproduced"])
            self.assertEqual([p["control"] for p in ev_["pairs"]], controls)
            self.assertEqual(ev_["mode"], sub)
            self.assertTrue(ev_["integrity"]["accepted"])

    def test_scenario_copies_equal_inputs(self):
        self.assertEqual((RUN_DIR / "controls-3500" / "scenario.json").read_bytes(),
                         (STAND / "scenario_controls_v3.json").read_bytes())
        self.assertEqual((RUN_DIR / "wire56-3300" / "scenario.json").read_bytes(),
                         (STAND / "scenario_wire56_v3.json").read_bytes())

    def test_every_record_marked_with_its_mode(self):
        for sub in ("controls-3500", "wire56-3300"):
            for p in (RUN_DIR / sub / "journals").glob("*.jsonl"):
                for line in p.read_text(encoding="utf-8").splitlines():
                    self.assertEqual(json.loads(line)["mode"], sub, p.name)

    def test_wire56_lines_reached_meter_and_recipient_unchanged(self):
        d = RUN_DIR / "wire56-3300"
        raw = (d / "wire56_messages.jsonl").read_bytes()
        self.assertNotIn(b"\r", raw)
        lines = raw.decode("utf-8")[:-1].split("\n")
        msgs = [json.loads(x) for x in lines]
        self.assertIsNone(AD.check_exchange(msgs[0], msgs[1:], 3300, OPTYPE))
        recs = [json.loads(x) for p in (d / "journals").glob("*.jsonl") for x in p.read_text(encoding="utf-8").splitlines()]
        bo = [r for r in recs if r["event"] == "block_open"]
        self.assertEqual([r["message_sha256"] for r in bo], [SC.sha256_text(lines[0])])
        self.assertEqual(sorted(r["message_sha256"] for r in recs if r["role"] == "recipient" and r["event"] == "open"),
                         sorted(SC.sha256_text(x) for x in lines[1:]))
        run_start = next(r for r in recs if r["event"] == "run_start")
        self.assertEqual(run_start["wire56_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(run_start["run_id"], msgs[0]["run_id"])

    def test_readiness_and_open_confirmations_in_order(self):
        for sub in ("controls-3500", "wire56-3300"):
            ev_ = json.loads((RUN_DIR / sub / "evaluation.json").read_text(encoding="utf-8"))
            for p in ev_["pairs"]:
                self.assertTrue(p["overlap"]["ready_before_opens"], p["control"])
            for t in ev_["tasks"]:
                self.assertTrue(t["conditions"]["open_confirmation"], (t["control"], t["side"]))

    def test_outside_window_records_two_per_block(self):
        ev_ = json.loads((RUN_DIR / "controls-3500" / "evaluation.json").read_text(encoding="utf-8"))
        outs = [v for p in ev_["pairs"] for v in p["outside_window_records"]]
        self.assertEqual(len(outs), 14)
        self.assertTrue(all(v["event"] == "request_outside_window" and v["slot"] == 36 and not v["planned"]
                            and v["sent_after_window_end_ns"] >= 0 for v in outs))
        self.assertTrue(all(t["norm"]["background"]["window_requests"] in (35, 34) for t in ev_["tasks"]))

    def test_tamper_results_hold_and_are_reproduced(self):
        rep = json.loads((RUN_DIR / "tamper" / "tamper_results.json").read_text(encoding="utf-8"))
        self.assertTrue(rep["all_checks_hold"])
        for v in rep["variants"].values():
            self.assertTrue(all(c["ok"] for c in v["checks"]))
        with tempfile.TemporaryDirectory() as t:
            out = Path(t) / "tamper"
            with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                self.assertEqual(TV.main([str(RUN_DIR / "controls-3500"), str(out)]), 0)
            again = json.loads((out / "tamper_results.json").read_text(encoding="utf-8"))
            for name in ("a", "b"):
                self.assertEqual(again["variants"][name]["checks"], rep["variants"][name]["checks"])
                for p in (RUN_DIR / "tamper" / name / "journals").glob("*.jsonl"):
                    self.assertEqual(p.read_bytes(), (out / name / "journals" / p.name).read_bytes())

    def test_tamper_copies_differ_from_source_only_in_named_records(self):
        src = RUN_DIR / "controls-3500" / "journals"
        rep = json.loads((RUN_DIR / "tamper" / "tamper_results.json").read_text(encoding="utf-8"))
        for name in ("a", "b"):
            changed = {c["event_id"] for c in rep["variants"][name]["changes"]}
            diff = set()
            for p in src.glob("*.jsonl"):
                a = p.read_text(encoding="utf-8").splitlines()
                b = (RUN_DIR / "tamper" / name / "journals" / p.name).read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(a), len(b))
                for x, y in zip(a, b):
                    if x != y:
                        r = json.loads(x)
                        diff.add(f"{r['clock_id']}:{r['seq']}")
            self.assertEqual(diff, changed)
            self.assertEqual(len(changed), 1 if name == "a" else 2)

    def test_no_absolute_paths_or_addresses_stored(self):
        paths = re.compile(r"[A-Za-z]:[\\/]|/home/|/Users/|\\\\Users\\\\")
        addrs = re.compile(r"\b\d{1,3}(\.\d{1,3}){3}:\d+|localhost:\d+")
        for p in RUN_DIR.rglob("*"):
            if p.is_file():
                text = p.read_text(encoding="utf-8")
                self.assertIsNone(paths.search(text), p.name)
                self.assertIsNone(addrs.search(text), p.name)

    def test_nodes_and_clients_never_saw_side_or_control(self):
        for sub in ("controls-3500", "wire56-3300"):
            names = [p for p in (RUN_DIR / sub / "journals").glob("*.jsonl")
                     if p.name.split("-")[0] in ("recipient", "meter", "service", "client")]
            self.assertTrue(names)
            for p in names:
                text = p.read_text(encoding="utf-8")
                for word in ("regular", "additional", '"side"', '"control"', '"order"', '"open_order"'):
                    self.assertNotIn(word, text, p.name)
                for c in ("C1", "C2", "C3", "C4", "C5", "C6", "C7", "W1"):
                    self.assertNotIn(f'"{c}"', text, p.name)

    def test_earlier_versions_still_reproduce(self):
        import evaluate as E1
        import evaluate_v2 as E2
        # bytes, not text: a newline translation would hide a stored CRLF
        self.assertEqual(E1.dumps(E1.evaluate_dir(STAND / "controls_run")).encode("utf-8"),
                         (STAND / "controls_run" / "evaluation.json").read_bytes())
        self.assertEqual(E2.dumps(E2.evaluate_dir(STAND / "controls_run_v2")).encode("utf-8"),
                         (STAND / "controls_run_v2" / "evaluation.json").read_bytes())


# ------------------------------------------------------------------ live processes

def can_bind():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
        return True
    except OSError:
        return False


def start_node(role, d, mode=MODE, env_extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("STAND_")}
    env.update({"STAND_BIND": "127.0.0.1:0", **(env_extra or {})})
    p = subprocess.Popen(PY + [str(STAND / "node_v3.py"), "--role", role, "--mode", mode, "--journal-dir", str(d)],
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


def write_wire56(path: Path):
    block, opens = wire56_pair()
    path.write_bytes(("\n".join(SC.dumps_line(m) for m in [block] + opens) + "\n").encode("utf-8"))


class ProcessesV3(unittest.TestCase):
    def setUp(self):
        if not can_bind():
            self.skipTest("cannot bind 127.0.0.1 here; live runs not executed")

    def test_runner_refuses_existing_dir_and_wrong_mode_inputs(self):
        with tempfile.TemporaryDirectory() as d:
            with redirect_stderr(io.StringIO()):
                self.assertEqual(RC.main([d, "--mode", MODE]), 2)
                self.assertEqual(RC.main([str(Path(d) / "x"), "--mode", "wire56-3300"]), 2)
                self.assertEqual(RC.main([str(Path(d) / "y"), "--mode", MODE, "--wire56-messages", "f"]), 2)
            self.assertEqual(os.listdir(d), [])

    def test_node_check_reports_python_clocks_and_mode(self):
        r = subprocess.run(PY + [str(STAND / "node_v3.py"), "--role", "recipient", "--mode", "wire56-3300", "--check"],
                           capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        info = json.loads(r.stdout)
        self.assertEqual((info["role"], info["mode"], info["window_ms"]), ("recipient", "wire56-3300", 3300))
        self.assertIn("resolution_ns", info["clocks"]["monotonic"])

    def test_nodes_refuse_other_formats_and_windows_and_record_it(self):
        with tempfile.TemporaryDirectory() as d:
            ps, sa = start_node("service", d, "wire56-3300")
            pm, ma = start_node("meter", d, "wire56-3300", {"STAND_SERVICE_ADDR": sa})
            pr, ra = start_node("recipient", d, "wire56-3300")
            try:
                block, opens = wire56_pair()
                m, r_ = SC.parse_addr(ma), SC.parse_addr(ra)
                self.assertEqual(SC.call(m, dict(block, duration_ms=3500))["status"], "refused")
                self.assertEqual(SC.call(m, dict(block, format="stand-v2-provisional"))["status"], "refused")
                self.assertEqual(SC.call(r_, dict(opens[0], side="regular"))["status"], 400)
                rep = SC.call(m, block)
                self.assertEqual(sorted(rep), ["block", "clock_id", "ready_ns", "run_id", "status"])
                self.assertEqual(rep["status"], "ready")
                ok = SC.call(r_, opens[0])
                self.assertEqual(sorted(ok), sorted(["status", "clock_id", "open_mono_ns", *AD.TASK_IDS]))
                env = {k: v for k, v in os.environ.items() if not k.startswith("STAND_")}
                env.update({"STAND_RECIPIENT_ADDR": ra, "STAND_METER_ADDR": ma, "STAND_SERVICE_ADDR": sa})
                c = subprocess.run(PY + [str(STAND / "connect_v3.py"), "--mode", "wire56-3300"], capture_output=True,
                                   text=True, encoding="utf-8", timeout=30, env=env)
                self.assertEqual(c.returncode, 0, c.stdout + c.stderr)
                self.assertTrue(json.loads(c.stdout)["meter_to_service"]["ok"])
                c = subprocess.run(PY + [str(STAND / "connect_v3.py"), "--mode", MODE], capture_output=True,
                                   text=True, encoding="utf-8", timeout=30, env=env)
                self.assertEqual(c.returncode, 1)
                done = SC.call(m, {"type": "await_block_end", "run_id": block["run_id"], "block": block["block"],
                                   "timeout_ms": 8000}, timeout=12)
                self.assertEqual(done["status"], "done")
                for a in (m, r_, SC.parse_addr(sa)):
                    SC.call(a, {"type": "stop"})
                for p in (pm, pr, ps):
                    p.wait(timeout=15)
            finally:
                for p in (pm, pr, ps):
                    end(p)
            recs = [json.loads(x) for f in Path(d).glob("*.jsonl") for x in f.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(sorted(r["reason"] for r in recs if r["event"] == "reject"),
                         ["block keys", "duration_ms differs from the mode window 3300", "open keys"])
            self.assertTrue(all(r["mode"] == "wire56-3300" for r in recs))
            self.assertNotIn("regular", json.dumps(recs))

    def test_live_local_run_controls(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            r = subprocess.run(PY + [str(STAND / "run_controls_v3.py"), str(out), "--mode", MODE],
                               capture_output=True, text=True, encoding="utf-8", timeout=300)
            self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
            self.assertTrue(json.loads((out / "expectations.json").read_text(encoding="utf-8"))["all_reproduced"])
            ev_ = json.loads((out / "evaluation.json").read_text(encoding="utf-8"))
            self.assertEqual({p["control"]: (p["regular"], p["additional"], p["overlap"]["state"], p["pair_outcome"])
                              for p in ev_["pairs"]},
                             {"C1": ("delivered", "delivered", "confirmed", "not_successful"),
                              "C2": ("delivered", "unknown", "gap", "unknown"),
                              "C3": ("delivered", "not_delivered", "confirmed", "success"),
                              "C4": ("delivered", "not_delivered", "confirmed", "unknown"),
                              "C5": ("delivered", "not_delivered", "confirmed", "not_successful"),
                              "C6": ("delivered", "unknown", "confirmed", "unknown"),
                              "C7": ("delivered", "unknown", "gap", "unknown")})
            # version 3.4: every closed block has its block file, verified on its own
            self.assertEqual([p["block_file_status"] for p in ev_["pairs"]], ["verified"] * 7)
            self.assertEqual(ev_["journal_format"], "stand-v3.4")
            t = Path(d) / "tamper"
            with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                self.assertEqual(TV.main([str(out), str(t)]), 0)

    def test_live_wire56_mode_remote_with_separately_started_nodes(self):
        with tempfile.TemporaryDirectory() as d:
            dirs = {r: Path(d) / f"node-{r}" for r in ("service", "meter", "recipient")}
            for x in dirs.values():
                x.mkdir()
            wfile = Path(d) / "wire56.jsonl"
            write_wire56(wfile)
            procs = []
            # version 3.1: a remote run needs the placement (host labels given at launch; here all on 127.0.0.1)
            labels = {"service": "TEST-DMZ", "meter": "TEST-CTRL", "recipient": "TEST-INTERNAL"}
            try:
                ps, sa = start_node("service", dirs["service"], "wire56-3300", {"STAND_HOST_LABEL": labels["service"]})
                procs.append(ps)
                pm, ma = start_node("meter", dirs["meter"], "wire56-3300", {"STAND_SERVICE_ADDR": sa,
                                                                             "STAND_HOST_LABEL": labels["meter"]})
                procs.append(pm)
                pr, ra = start_node("recipient", dirs["recipient"], "wire56-3300",
                                    {"STAND_HOST_LABEL": labels["recipient"]})
                procs.append(pr)
                env = {k: v for k, v in os.environ.items() if not k.startswith("STAND_")}
                env.update({"STAND_RECIPIENT_ADDR": ra, "STAND_METER_ADDR": ma, "STAND_SERVICE_ADDR": sa,
                            "STAND_PLACEMENT": "coordinator=TEST-COORD," + ",".join(f"{k}={v}" for k, v in labels.items())})
                out = Path(d) / "run"
                r = subprocess.run(PY + [str(STAND / "run_controls_v3.py"), str(out), "--mode", "wire56-3300",
                                         "--remote", "--wire56-messages", str(wfile)],
                                   capture_output=True, text=True, encoding="utf-8", timeout=180, env=env)
                self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
                for p in procs:
                    p.wait(timeout=20)
            finally:
                for p in procs:
                    end(p)
            ev_ = json.loads((out / "evaluation.json").read_text(encoding="utf-8"))
            p = ev_["pairs"][0]
            self.assertEqual((p["control"], p["overlap"]["state"], p["pair_outcome"]), ("W1", "confirmed", "success"))
            for role, x in dirs.items():
                for f in x.glob(f"{role}-*.jsonl"):
                    self.assertEqual(f.read_bytes(), (out / "journals" / f.name).read_bytes(), f.name)
            for f in (out / "journals").glob("*.jsonl"):
                self.assertNotRegex(f.read_text(encoding="utf-8"), r"127\.0\.0\.1:\d+")


# ------------------------------------------------------------------ version 3.1 (messages 28 and 29)

def meter_req(j, side, slot):
    return find(j, "meter-m.jsonl", lambda r: r.get("req_seq") == slot and r.get("task") == IDS[side]["task"])


def coord_insert(j, after, event, fields):
    """Insert a coordinator record right after the first record of event 'after'; renumber."""
    c = j["coordinator.jsonl"]
    i = next(n for n, r in enumerate(c) if r["event"] == after)
    c.insert(i + 1, {"event": event, "role": "coordinator", "clock_id": "coordinator-c", "seq": 0, "perf_ns": 0,
                     "mono_ns": 0, "wall_utc_ns": 1_800_000_000_000_000_000, "mode": c[0]["mode"], **fields})
    renumber(j, "coordinator.jsonl")


def add_client(j, side="additional"):
    """A client journal of one task whose answers acknowledge the recipient's part records."""
    parts = [r for r in j["recipient-r.jsonl"] if r["event"] == "part" and r["task"] == IDS[side]["task"]]
    items = []
    for n, r in enumerate(parts):
        items.append((C0 + 2 * n * MS, "send", {**IDS[side], "tick": r["tick"], "action": "attempt", "part": r["part"],
                                                "payload_sha256": r["payload_sha256"]}))
        items.append((C0 + (2 * n + 1) * MS, "answer", {**IDS[side], "tick": r["tick"], "action": "attempt",
                                                        "part": r["part"], "status": 200, "ack_seq": r["seq"],
                                                        "recipient_clock_id": "recipient-r", "send_seq": 2 * n + 2}))
    j["client-x.jsonl"] = numbered("client", "client-x", items, {})


def add_service(j, skip=()):
    rids = [r["request_id"] for r in j["meter-m.jsonl"] if r["event"] in ("request", "request_outside_window")
            and r["request_id"] not in skip]
    mode = j["meter-m.jsonl"][0].get("mode", MODE)          # the service runs in the mode of the meter
    j["service-s.jsonl"] = numbered("service", "service-s", [(i + 1, "answer", {"request_id": x, "delay_ms": 0,
                                                                                "held_ns": 1000})
                                                             for i, x in enumerate(rids)], {}, mode=mode)


class Marks31(unittest.TestCase):
    """Message 28: complete lists of events and fields, non-negative integer marks, order of marks, matching
    acknowledgements; the two negative controls of message 28 on invented journals."""

    def test_part_typo_refused_where_skipping_it_would_give_success(self):
        j = build(add=C1_ADD)
        self.assertEqual(pair(ev(j))["pair_outcome"], "not_successful")
        lenient = copy.deepcopy(j)            # what a program that skips the record would see
        third = find(lenient, "recipient-r.jsonl", lambda r: r["event"] == "part" and r["part"] == 3
                     and r["task"] == IDS["additional"]["task"])
        lenient["recipient-r.jsonl"].remove(third)
        self.assertEqual(task(ev(lenient), "additional")["parts_matching"], [1, 2])
        for new_type in ("part_typo", "heartbeat"):
            with self.subTest(new_type=new_type):
                t = copy.deepcopy(j)
                find(t, "recipient-r.jsonl", lambda r: r["event"] == "part" and r["part"] == 3
                     and r["task"] == IDS["additional"]["task"])["event"] = new_type
                res = ev(t)
                want = "missing field hb" if new_type == "heartbeat" else "unknown event type 'part_typo' for role recipient"
                self.assertEqual([x["reason"] for x in res["integrity"]["refused_records"]], [want])
                self.assertEqual(task(res, "additional")["outcome"], "unknown")
                self.assertEqual(task(res, "regular")["outcome"], "unknown")
                self.assertEqual(pair(res)["pair_outcome"], "unknown")

    def test_heartbeat_carrying_part_fields_refused(self):
        j = build()
        r = find(j, "recipient-r.jsonl", lambda r: r["event"] == "part" and r["task"] == IDS["additional"]["task"])
        r.update({"event": "heartbeat", "hb": 99, "scope": [[RUN, BLK]]})
        res = ev(j)
        self.assertEqual([x["reason"] for x in res["integrity"]["refused_records"]], ["additional field run_id"])
        self.assertNotEqual(pair(res)["pair_outcome"], "success")

    def test_negative_latency_with_class_within_is_not_used(self):
        j = build(lat={("additional", 17): 150 * MS})
        self.assertEqual(pair(ev(j))["pair_outcome"], "not_successful")
        r = meter_req(j, "additional", 17)
        r.update({"answered_perf_ns": r["sent_perf_ns"] - 100, "latency_ns": -100, "class": "within",
                  "violation": False})
        res = ev(j)
        f = [x for x in res["integrity"]["failures"] if x["kind"] == "recomputation"]
        self.assertEqual(sorted(f[0]["fields"]), ["answered_perf_ns", "latency_ns"])
        self.assertEqual([u["event_id"] for u in res["integrity"]["meter_records_not_used"]], [f"meter-m:{r['seq']}"])
        self.assertIn("latency_ns < 0", res["integrity"]["meter_records_not_used"][0]["problems"])
        self.assertEqual(task(res, "additional")["norm"]["planned"]["missing"], [RQ["additional"][2]])
        p = pair(res)
        self.assertEqual((p["planned_norm_additional"], p["pair_outcome"]), ("unknown", "unknown"))

    def test_marks_are_non_negative_integers(self):
        cases = [("recipient-r.jsonl", "heartbeat", "perf_ns", -1, "common field perf_ns has a wrong type"),
                 ("recipient-r.jsonl", "heartbeat", "seq", 2.5, "common field seq has a wrong type"),
                 ("recipient-r.jsonl", "part", "tick", -1, "field tick has a wrong type"),
                 ("recipient-r.jsonl", "part", "part", 4, "field part has a wrong type"),
                 ("meter-m.jsonl", "request", "sent_perf_ns", 1.5, "field sent_perf_ns has a wrong type"),
                 ("meter-m.jsonl", "request", "answered_perf_ns", True, "field answered_perf_ns has a wrong type"),
                 ("meter-m.jsonl", "request", "class", "fine", "field class has a wrong type"),
                 ("meter-m.jsonl", "request", "status", "OK", "field status has a wrong type"),
                 ("meter-m.jsonl", "request", "planned_order", 5, "field planned_order has a wrong type"),
                 ("recipient-r.jsonl", "heartbeat", "scope", [["x", "y"]], "field scope has a wrong type"),
                 ("recipient-r.jsonl", "deadline_covered", "since_open_mono_ns", -5,
                  "field since_open_mono_ns has a wrong type")]
        for name, event, field, value, reason in cases:
            with self.subTest(field=field, value=value):
                j = build()
                find(j, name, lambda r: r["event"] == event)[field] = value
                res = ev(j)
                self.assertIn(reason, [x["reason"] for x in res["integrity"]["refused_records"]])
                self.assertFalse(res["integrity"]["accepted"])
        j = build()
        find(j, "recipient-r.jsonl", lambda r: r["event"] == "heartbeat")["seq"] = 0     # seq starts at 1
        with self.assertRaises(E.JoinError):
            ev(j)

    def test_order_send_answer_record(self):
        for field, problem in (("answered_perf_ns", "perf_ns < answered_perf_ns"),
                               ("request_line_perf_ns", "request_line_perf_ns < sent_perf_ns"),
                               ("thread_perf_ns", "sent_perf_ns < thread_perf_ns")):
            with self.subTest(field=field):
                j = build()
                r = meter_req(j, "regular", 3)
                if field == "answered_perf_ns":
                    r["answered_perf_ns"] = r["perf_ns"] + 5
                    r["latency_ns"] = r["answered_perf_ns"] - r["sent_perf_ns"]
                elif field == "request_line_perf_ns":
                    r[field] -= 5
                else:
                    r[field] += 5
                res = ev(j)
                self.assertEqual(res["integrity"]["meter_records_not_used"][0]["problems"], [problem])
                self.assertEqual(pair(res)["planned_missing"], [RQ["regular"][0]])
                self.assertEqual(pair(res)["pair_outcome"], "unknown")

    def test_ok_without_request_line_not_used(self):
        j = build()
        meter_req(j, "regular", 10)["request_line_perf_ns"] = None
        res = ev(j)
        self.assertEqual(res["integrity"]["meter_records_not_used"][0]["problems"],
                         ["status ok without request_line_perf_ns"])

    def test_complete_event_lists(self):
        # stand-v3.2 (Codex message 34): the recipient records the coordinator's liveness probe; stand-v3.1 does not
        self.assertEqual(set(E.SCHEMA["recipient"]), {"start", "open", "refusal", "renewal", "part", "probe", "reject",
                                                      "heartbeat", "deadline_covered", "alive_probe", "close"})
        self.assertEqual(set(E.SCHEMA_V31["recipient"]), set(E.SCHEMA["recipient"]) - {"alive_probe"})
        self.assertEqual(set(E.SCHEMA["coordinator"]) - set(E.SCHEMA_V31["coordinator"]), {"alive_sent", "alive_reply"})
        self.assertEqual(set(E.SCHEMA_V31["coordinator"]) - set(E.SCHEMA["coordinator"]), {"recipient_alive"})
        self.assertEqual(E.FORMATS, ("stand-v3.1", "stand-v3.2", "stand-v3.3", "stand-v3.4"))
        # stand-v3.4 (Codex message 52): dispatch of the meter, accept of the service, block_file of the coordinator
        self.assertEqual({r: set(E.SCHEMA_V34[r]) - set(E.SCHEMA_V33[r]) for r in E.SCHEMA_V34},
                         {"recipient": set(), "meter": {"dispatch"}, "service": {"accept"}, "client": set(),
                          "coordinator": {"block_file", "seal"}})
        for role in E.SCHEMA_V34:
            self.assertEqual(E.SCHEMA_V34[role]["start"][0]["clock_source"], E.CLOCKSRC)
        self.assertEqual(set(E.SCHEMA_V34["service"]["answer"][0]) - set(E.SCHEMA_V33["service"]["answer"][0]),
                         {"run_id", "block", "session", "task", "operation", "accept_seq", "reply_written",
                          "replied_perf_ns"})
        for ev_ in ("cut_ack", "client_cut", "restart_ack"):
            self.assertEqual(set(E.SCHEMA_V34["coordinator"][ev_][0]) - set(E.SCHEMA_V33["coordinator"][ev_][0]),
                             set(E.DIGEST))
        self.assertEqual(set(E.SCHEMA_V34["meter"]["request"][0]) - set(E.SCHEMA_V33["meter"]["request"][0]),
                         {"dispatch_seq"})
        self.assertEqual(set(E.SCHEMA_V34["coordinator"]["run_end"][0]) - set(E.SCHEMA_V33["coordinator"]["run_end"][0]),
                         {"seal_from_bytes", "seal_to_bytes", "seal_chain_sha256"})
        # stand-v3.3 (Codex message 38): boundaries of every journal before block_end
        for role in ("recipient", "meter", "service"):
            self.assertEqual(set(E.SCHEMA_V33[role]) - set(E.SCHEMA[role]), {"cut"})
        self.assertEqual(set(E.SCHEMA_V33["client"]), set(E.SCHEMA["client"]))
        self.assertEqual(set(E.SCHEMA_V33["coordinator"]) - set(E.SCHEMA["coordinator"]),
                         {"cut_sent", "cut_ack", "cut_unconfirmed", "client_cut", "client_cut_unconfirmed", "restart_ack"})
        self.assertEqual(set(E.SCHEMA["meter"]), {"start", "block_open", "request", "request_outside_window",
                                                  "send_delay_set", "session_check", "block_close", "reject", "close"})
        self.assertEqual(set(E.SCHEMA["service"]), {"start", "delay_set", "answer", "close"})
        self.assertEqual(set(E.SCHEMA["client"]), {"start", "ready", "go", "abort", "send", "answer", "done"})
        self.assertEqual(set(E.SCHEMA), {"recipient", "meter", "service", "client", "coordinator"})

    def test_client_acknowledgement_must_name_the_record(self):
        j = build()
        add_client(j)
        res = ev(j)
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        self.assertEqual(res["context"]["client_acknowledgements_checked"], 2)
        hb = find(j, "recipient-r.jsonl", lambda r: r["event"] == "heartbeat")
        find(j, "client-x.jsonl", lambda r: r["event"] == "answer")["ack_seq"] = hb["seq"]
        res = ev(j)
        self.assertEqual(kinds(res), ["acknowledgement"])
        self.assertIn("names a 'heartbeat' record, expected 'part'", res["integrity"]["failures"][0]["detail"])
        self.assertEqual(task(res, "additional")["outcome"], "unknown")

    def test_client_answer_must_name_its_own_send(self):
        j = build()
        add_client(j)
        find(j, "client-x.jsonl", lambda r: r["event"] == "answer")["send_seq"] = 99
        self.assertEqual(kinds(ev(j)), ["acknowledgement"])

    def test_service_must_have_answered_every_ok_request(self):
        j = build()
        add_service(j)
        self.assertTrue(ev(j)["integrity"]["accepted"])
        add_service(j, skip={RQ["regular"][1]})
        res = ev(j)
        self.assertEqual(kinds(res), ["service_answer"])
        self.assertEqual(pair(res)["planned_norm_block"], "unknown")


class Boundary31(unittest.TestCase):
    """Message 28 item 1: D + u <= L met, D - u > L violated, otherwise unknown; at L - u, L, L + u, L + u + 1 ns."""

    def test_compare_limit(self):
        for L in (DL, E.NORM_NS):
            for u in (1, 100, 15_625_000):
                self.assertEqual([E.compare_limit(d, u, L) for d in (L - u, L, L + u, L + u + 1)],
                                 ["met", "unknown", "unknown", "violated"])

    def test_deadline_3000_ms(self):
        for u in (15_625_000, 100):
            got = []
            for d in (DL - u, DL, DL + u, DL + u + 1):
                a = task(ev(build(add=((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 29, d)), u_r=u)), "additional")
                got.append((a["outcome"], a["third_part"]["deadline_class"]))
            self.assertEqual(got, [("delivered", "in_time"), ("unknown", "indeterminate"),
                                   ("unknown", "indeterminate"), ("not_delivered", "late")], u)

    def test_norm_100_ms(self):
        for u in (100, 1):
            got = []
            for lat in (E.NORM_NS - u, E.NORM_NS, E.NORM_NS + u, E.NORM_NS + u + 1):
                res = ev(build(lat={("regular", 3): lat}, u_m=u))
                got.append((pair(res)["planned_norm_regular"],
                            task(res, "regular")["norm"]["planned"]["recorded"][0]["class"]))
            self.assertEqual(got, [("held", "within"), ("unknown", "indeterminate"), ("unknown", "indeterminate"),
                                   ("violated", "exceeded")], u)

    def test_controller_decision_deadline_is_stated_not_exercised(self):
        res = ev(build())
        self.assertEqual(res["mode_settings"]["controller_decision_deadline"],
                         "strictly under 250 ms; not exercised by this stand")
        self.assertIn("not exercised by this stand", E.RULES["compare"])


def add_successor(j, prev="recipient-r", clock="recipient-s"):
    j[f"{clock}.jsonl"] = numbered("recipient", clock, [(O + 5000 * MS, "heartbeat", {"hb": 1, "scope": []})],
                                   {"previous_clock_id": prev, "heartbeat_ns": 100 * MS, "deadline_ns": DL})


HELLO_S = {"node_role": "recipient", "node_clock_id": "recipient-s", "python": "3.12.3", "node_mode": MODE,
           "perf_resolution_ns": 1, "monotonic_resolution_ns": 1, "host_label": SC.LOOPBACK_LABEL}
PROBE, OLD_PROBE, OTHER_BLOCK = h("probe"), h("old probe"), h("previous block")


def recipient_append(j, clock, fields):
    """Append a record to a recipient journal (before its close record, if any); returns its seq."""
    rj = j[f"{clock}.jsonl"]
    at = len(rj) - 1 if rj[-1]["event"] == "close" else len(rj)
    prev = rj[at - 1]
    t = prev["perf_ns"] + MS
    rec = {"role": "recipient", "clock_id": clock, "seq": prev["seq"] + 1, "perf_ns": t, "mono_ns": t,
           "wall_utc_ns": 1_800_000_000_000_000_000 + t, "mode": prev["mode"], **fields}
    rj.insert(at, rec)
    for n, r in enumerate(rj[at + 1:], rec["seq"] + 1):
        r["seq"] = n
    return rec["seq"]


def add_alive(j, *, sent_after="session_check_reply", clock="recipient-r", reply_probe=PROBE, record=True,
              record_probe=PROBE, record_block=BLK, status=200, alive_seq=None):
    """v3.2 liveness (Codex message 34): alive_sent with PROBE after `sent_after`, alive_reply after the session check
    reply; the recipient's own alive_probe record appended to `clock` unless record is False."""
    seq = recipient_append(j, clock, {"event": "alive_probe", "run_id": RUN, "block": record_block,
                                      "probe_id": record_probe}) if record else None
    coord_insert(j, sent_after, "alive_sent", {"run_id": RUN, "block": BLK, "probe_id": PROBE})
    coord_insert(j, "session_check_reply" if sent_after != "session_check_reply" else "alive_sent", "alive_reply",
                 {"run_id": RUN, "block": BLK, "reply_status": status, "recipient_clock_id": clock,
                  "probe_id": reply_probe, "alive_seq": alive_seq if alive_seq is not None else seq})


class Restart31(unittest.TestCase):
    """Message 28 item 3: an unexplained successor makes negative outcomes on that clock unknown unless the break
    is localised; separate reason code and number of affected tasks; other clocks are not affected."""

    def test_unexplained_successor_reason_code_and_count(self):
        j = build()
        add_successor(j)
        res = ev(j)
        a = task(res, "additional")
        self.assertEqual((a["outcome"], a["reason_code"], a["break_localised"]),
                         ("unknown", "unexplained_successor", False))
        self.assertEqual(task(res, "regular")["outcome"], "delivered")
        self.assertEqual([(b["clock_id"], b["reason_code"], b["tasks_on_clock"], b["negative_outcomes_made_unknown"],
                           b["affected_tasks"]) for b in res["recipient_clock_breaks"]],
                         [("recipient-r", "unexplained_successor", 2, 1, ["C9/additional"])])

    def test_break_localised_by_a_later_reply_of_the_same_clock(self):
        j = build()
        add_successor(j)
        add_alive(j)
        res = ev(j)
        a = task(res, "additional")
        self.assertEqual((a["outcome"], a["break_localised"]), ("not_delivered", True))
        self.assertEqual(res["recipient_clock_breaks"][0]["negative_outcomes_made_unknown"], 0)
        self.assertEqual(res["recipient_clock_breaks"][0]["tasks_with_break_localised"], ["C9/regular", "C9/additional"])

    def test_reply_of_the_successor_or_before_coverage_does_not_localise(self):
        for after, clock in (("session_check_reply", "recipient-s"), ("clients_go", "recipient-r")):
            with self.subTest(after=after, clock=clock):
                j = build()
                add_successor(j)
                add_alive(j, sent_after=after, clock=clock)
                a = task(ev(j), "additional")
                self.assertEqual((a["outcome"], a["reason_code"]), ("unknown", "unexplained_successor"))

    def test_other_clocks_not_affected(self):
        j = build()
        j["recipient-q.jsonl"] = numbered("recipient", "recipient-q", [(O - 9000 * MS, "heartbeat", {"hb": 1, "scope": []})],
                                          {"previous_clock_id": None, "heartbeat_ns": 100 * MS, "deadline_ns": DL})
        add_successor(j, prev="recipient-q", clock="recipient-z")
        res = ev(j)
        self.assertEqual(task(res, "additional")["outcome"], "not_delivered")
        self.assertEqual([(b["clock_id"], b["unexplained"], b["tasks_on_clock"], b["negative_outcomes_made_unknown"])
                          for b in res["recipient_clock_breaks"]], [("recipient-q", True, 0, 0)])

    def test_planned_restart_is_explained(self):
        j = build()
        add_successor(j)
        coord_insert(j, "session_check_reply", "restart_planned",
                     {"run_id": RUN, "block": BLK, "previous_clock_id": "recipient-r", "graceful": True})
        coord_insert(j, "restart_planned", "role_hello", HELLO_S)
        res = ev(j)
        self.assertEqual(task(res, "additional")["outcome"], "not_delivered")
        self.assertEqual(res["recipient_clock_breaks"][0]["reason_code"], "explained_restart")

    def test_records_of_one_task_on_two_clocks_unknown_even_after_planned_restart(self):
        j = build()
        j["recipient-s.jsonl"] = numbered("recipient", "recipient-s", [
            (O + 5000 * MS, "reject", {"kind": "attempt", "reason": "task not open", **IDS["additional"], "part": 3})],
            {"previous_clock_id": "recipient-r", "heartbeat_ns": 100 * MS, "deadline_ns": DL})
        coord_insert(j, "session_check_reply", "restart_planned",
                     {"run_id": RUN, "block": BLK, "previous_clock_id": "recipient-r", "graceful": True})
        coord_insert(j, "restart_planned", "role_hello", HELLO_S)
        a = task(ev(j), "additional")
        self.assertEqual((a["outcome"], a["failed_conditions"]), ("unknown", ["single_recipient_clock"]))


class Alive34(unittest.TestCase):
    """Codex message 34: a break is localised only by a fresh probe after the coverage confirmation, answered by the
    same recipient clock with that probe_id and recorded by the recipient after its deadline_covered record. A late
    hello, a delayed old reply and a reply repeated from another block do not localise."""

    def outcome(self, j):
        a = task(ev(j), "additional")
        return a["outcome"], a["break_localised"]

    def test_fresh_probe_localises(self):
        j = build()
        add_successor(j)
        add_alive(j)
        self.assertEqual(self.outcome(j), ("not_delivered", True))

    def test_late_hello_of_the_same_clock_does_not_localise(self):
        j = build()
        add_successor(j)
        coord_insert(j, "session_check_reply", "role_hello", {**HELLO_S, "node_clock_id": "recipient-r"})
        self.assertEqual(self.outcome(j), ("unknown", False))

    def test_delayed_reply_to_a_probe_sent_before_coverage(self):
        j = build()
        add_successor(j)
        add_alive(j, sent_after="clients_go")          # probe sent before coverage_confirmed, reply recorded after it
        res = ev(j)
        self.assertEqual(kinds(res), [])
        self.assertEqual((task(res, "additional")["outcome"], task(res, "additional")["break_localised"]),
                         ("unknown", False))

    def test_reply_repeated_from_another_block(self):
        j = build()
        add_successor(j)
        add_alive(j, reply_probe=OLD_PROBE, record_probe=OLD_PROBE, record_block=OTHER_BLOCK)
        res = ev(j)
        self.assertEqual(kinds(res), ["liveness"])
        self.assertEqual(task(res, "additional")["outcome"], "unknown")
        self.assertFalse(task(res, "additional")["break_localised"])

    def test_reply_of_the_successor_clock(self):
        j = build()
        add_successor(j)
        add_alive(j, clock="recipient-s")
        self.assertEqual(self.outcome(j), ("unknown", False))

    def test_reply_without_the_recipient_record(self):
        j = build()
        add_successor(j)
        add_alive(j, record=False, alive_seq=99)
        res = ev(j)
        self.assertEqual(kinds(res), ["liveness"])
        self.assertEqual(task(res, "additional")["outcome"], "unknown")

    def test_no_successor_no_check_needed(self):
        j = build()
        add_alive(j)
        res = ev(j)
        self.assertTrue(res["integrity"]["accepted"])
        self.assertEqual(task(res, "additional")["outcome"], "not_delivered")


class StoredV32(unittest.TestCase):
    """The live run of version 3.2 (controls_run_v32/controls-3500, C1-C7): recount, the liveness links, and two
    controls of message 34 on copies: a reply repeated from the previous block and a reply in the name of the
    predecessor clock without its record."""

    RUN = STAND / "controls_run_v32" / "controls-3500"

    def setUp(self):
        if not (self.RUN / "evaluation.json").is_file():
            self.skipTest("stand/controls_run_v32/controls-3500 is not present")
        self.logs, _ = E.load_dir(self.RUN)
        co = self.logs["coordinator.jsonl"]
        self.block_of = {r["control"]: r["block"] for r in co if r["event"] == "declare_block"}

    def copy(self):
        return json.loads(json.dumps(self.logs))

    def test_recount_reproduces_the_stored_evaluation(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "ev.json"
            r = subprocess.run(PY + [str(STAND / "evaluate_v3.py"), str(self.RUN), "--out", str(out)],
                               capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r.returncode, 0, r.stderr[-2000:])
            self.assertEqual(out.read_bytes(), (self.RUN / "evaluation.json").read_bytes())

    def test_every_answered_probe_is_linked_after_coverage(self):
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        sent = {r["block"]: r for r in co if r["event"] == "alive_sent"}
        recs = {rows[0]["clock_id"]: {r["seq"]: r for r in rows} for k, rows in logs.items() if k.startswith("recipient-")}
        linked = []
        for r in co:
            if r["event"] != "alive_reply" or r["reply_status"] != 200:
                continue
            probe = recs[r["recipient_clock_id"]][r["alive_seq"]]
            covered = [x["seq"] for x in recs[r["recipient_clock_id"]].values()
                       if x["event"] == "deadline_covered" and x["block"] == r["block"]]
            self.assertEqual((probe["event"], probe["probe_id"], probe["block"]),
                             ("alive_probe", sent[r["block"]]["probe_id"], r["block"]))
            self.assertTrue(all(c < probe["seq"] for c in covered))
            linked.append(r["block"])
        self.assertEqual(len(linked), 6)                 # C2: the recipient did not answer
        res = E.evaluate_journals(logs)
        self.assertEqual((res["journal_format"], res["integrity"]["accepted"]), ("stand-v3.2", True))

    def test_reply_repeated_from_the_previous_block(self):
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        c6 = next(r for r in co if r["event"] == "alive_reply" and r["block"] == self.block_of["C6"])
        c7 = next(r for r in co if r["event"] == "alive_reply" and r["block"] == self.block_of["C7"])
        c7.update(probe_id=c6["probe_id"], alive_seq=c6["alive_seq"], recipient_clock_id=c6["recipient_clock_id"])
        res = E.evaluate_journals(logs)
        self.assertIn("liveness", kinds(res))
        add = next(t for t in res["tasks"] if t["control"] == "C7" and t["side"] == "additional")
        self.assertEqual((add["outcome"], add["break_localised"]), ("unknown", False))

    def test_reply_in_the_name_of_the_predecessor_without_its_record(self):
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        c7 = next(r for r in co if r["event"] == "alive_reply" and r["block"] == self.block_of["C7"])
        res0 = E.evaluate_journals(self.copy())
        (brk,) = [b for b in res0["recipient_clock_breaks"] if b["reason_code"] == "unexplained_successor"]
        c7["recipient_clock_id"] = brk["clock_id"]
        res = E.evaluate_journals(logs)
        self.assertIn("liveness", kinds(res))
        add = next(t for t in res["tasks"] if t["control"] == "C7" and t["side"] == "additional")
        self.assertFalse(add["break_localised"])
        self.assertEqual(add["outcome"], "unknown")


class Registration35(unittest.TestCase):
    """Codex message 35: a service confirms the requests of a block only if the coordinator registered it before the
    block started; earlier blocks never depend on a later new source; the archive-wide rule of message 32 is kept
    apart (service_confirmation.archive_rule). Also: a late role_hello never localises a break in a 3.1 journal."""

    W1 = STAND / "controls_run_v3" / "wire56-3300"
    C35 = STAND / "controls_run_v32" / "controls-3500"
    C31 = STAND / "controls_run_v3" / "controls-3500"

    def setUp(self):
        for d in (self.W1, self.C35, self.C31):
            if not (d / "evaluation.json").is_file():
                self.skipTest(f"{d.name} is not present")

    @staticmethod
    def move_after(co, record, anchor):
        """Move a coordinator record right after `anchor`, keeping the time order of the journal."""
        co.remove(record)
        i = co.index(anchor)
        record.update(perf_ns=anchor["perf_ns"] + 1, mono_ns=anchor["mono_ns"], wall_utc_ns=anchor["wall_utc_ns"] + 1)
        co.insert(i + 1, record)
        for n, r in enumerate(co, 1):
            r["seq"] = n

    def test_registration_after_the_block_confirms_nothing(self):
        logs, _ = E.load_dir(self.W1)
        co = logs["coordinator.jsonl"]
        hello = next(r for r in co if r["event"] == "role_hello" and r["node_role"] == "service")
        self.move_after(co, hello, next(r for r in co if r["event"] == "block_end"))
        res = E.evaluate_journals(logs)
        sc_ = res["service_confirmation"]
        self.assertEqual(kinds(res), ["service_answer"])
        self.assertEqual((sc_["ok_requests_confirmed_once"], sc_["archive_rule"]["ok_requests_confirmed_once"],
                          sc_["archive_rule"]["status"], len(sc_["blocks_without_a_service_registered_before_start"]),
                          len(sc_["ok_requests_answered_only_by_services_registered_after_the_block_started"])),
                         (0, 68, "each_ok_request_confirmed_once", 1, 68))
        self.assertEqual((pair(res)["pair_outcome"], pair(res)["success_unverified"]), ("unknown", True))

    def test_late_new_source_does_not_touch_earlier_blocks(self):
        logs, _ = E.load_dir(self.C35)
        before = {p["control"]: p["pair_outcome"] for p in E.evaluate_journals(json.loads(json.dumps(logs)))["pairs"]}
        co = logs["coordinator.jsonl"]
        block_of = {r["control"]: r["block"] for r in co if r["event"] == "declare_block"}
        (mname,) = [k for k in logs if k.startswith("meter-")]
        c1_ok = [r["request_id"] for r in logs[mname] if r["event"] == "request" and r["status"] == "ok"
                 and r["block"] == block_of["C1"]]
        (sname,) = [k for k in logs if k.startswith("service-")]
        svc = logs[sname]
        new_clock = "service-0000000000aa"
        start = json.loads(json.dumps(svc[0]))
        answers = [json.loads(json.dumps(r)) for r in svc if r["event"] == "answer" and r["request_id"] in c1_ok]
        close = json.loads(json.dumps(svc[-1]))
        foreign = [start] + answers + [close]
        for n, r in enumerate(foreign, 1):
            r["clock_id"], r["seq"] = new_clock, n
        logs[new_clock + ".jsonl"] = foreign
        hello = json.loads(json.dumps(next(r for r in co if r["event"] == "role_hello" and r["node_role"] == "service")))
        hello["node_clock_id"] = new_clock
        anchor = next(r for r in co if r["event"] == "block_start" and r["block"] == block_of["C3"])
        co.insert(co.index(anchor) + 1, hello)
        self.move_after(co, hello, anchor)
        res = E.evaluate_journals(logs)
        sc_ = res["service_confirmation"]
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"][:3])
        self.assertEqual({p["control"]: p["pair_outcome"] for p in res["pairs"]}, before)
        self.assertEqual((sc_["answers_from_services_registered_after_the_block_started"], sc_["archive_rule"]["status"]),
                         (len(c1_ok), "answers_missing_or_repeated"))
        self.assertGreater(len(c1_ok), 0)

    def c35_with(self, change):
        logs, _ = E.load_dir(self.C35)
        co = logs["coordinator.jsonl"]
        block_of = {r["control"]: r["block"] for r in co if r["event"] == "declare_block"}
        change(logs, co, block_of)
        return E.evaluate_journals(logs), block_of

    def test_message36_registration_between_c3_and_c4(self):
        def change(logs, co, block_of):
            hello = next(r for r in co if r["event"] == "role_hello" and r["node_role"] == "service")
            self.move_after(co, hello, next(r for r in co if r["event"] == "block_end" and r["block"] == block_of["C3"]))
        res, block_of = self.c35_with(change)
        sc_ = res["service_confirmation"]
        p3 = next(p for p in res["pairs"] if p["control"] == "C3")
        c3_ok = sum(1 for x in sc_["ok_requests_without_service_answer"])
        self.assertEqual((sc_["ok_requests"], sc_["ok_requests_confirmed_once"], sc_["archive_rule"]["ok_requests_confirmed_once"]),
                         (503, 287, 503))
        self.assertEqual(sorted(sc_["blocks_without_a_service_registered_before_start"]),
                         sorted(block_of[c] for c in ("C1", "C2", "C3")))
        self.assertEqual((p3["pair_outcome"], p3["pair_outcome_archive_rule"], p3["success_unverified"]),
                         ("unknown", "success", True))
        self.assertEqual(c3_ok, 503 - 287)

    def test_message36_late_registration_without_a_journal_after_all_blocks(self):
        def change(logs, co, block_of):
            hello = json.loads(json.dumps(next(r for r in co if r["event"] == "role_hello" and r["node_role"] == "service")))
            hello["node_clock_id"] = "service-0000000000bb"
            last_end = [r for r in co if r["event"] == "block_end"][-1]
            co.insert(co.index(last_end) + 1, hello)
            self.move_after(co, hello, last_end)
        res, block_of = self.c35_with(change)
        sc_ = res["service_confirmation"]
        p3 = next(p for p in res["pairs"] if p["control"] == "C3")
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"][:2])
        self.assertEqual((sc_["ok_requests_confirmed_once"], sc_["status"], sc_["archive_rule"]["status"],
                          sc_["archive_rule"]["integrity_accepted"], sc_["service_journals_registered_after_every_block_started"]),
                         (503, "each_ok_request_confirmed_once", "service_journal_missing", False, ["service-0000000000bb"]))
        self.assertEqual((p3["pair_outcome"], p3["pair_outcome_archive_rule"]), ("success", "unknown"))

    def test_late_role_hello_in_a_31_journal_does_not_localise(self):
        logs, _ = E.load_dir(self.C31)
        co = logs["coordinator.jsonl"]
        res0 = E.evaluate_journals(json.loads(json.dumps(logs)))
        (brk,) = [b for b in res0["recipient_clock_breaks"] if b["reason_code"] == "unexplained_successor"]
        early = json.loads(json.dumps(next(r for r in co if r["event"] == "role_hello"
                                           and r["node_clock_id"] == brk["clock_id"])))
        alive = [r for r in co if r["event"] == "recipient_alive"][-1]
        i = co.index(alive)
        early.update(perf_ns=alive["perf_ns"], mono_ns=alive["mono_ns"], wall_utc_ns=alive["wall_utc_ns"])
        co[i] = early                                   # the last liveness reply replaced by a repeated early hello
        for n, r in enumerate(co, 1):
            r["seq"] = n
        res = E.evaluate_journals(logs)
        self.assertEqual(res["journal_format"], "stand-v3.1")
        self.assertEqual([t["break_localised"] for t in res["tasks"] if t.get("break_localised") is not None],
                         [False] * brk["tasks_on_clock"])


class Rule4V31(unittest.TestCase):
    """Message 28 item 4: four planned requests per side, both sides required, a missing record never proves
    success; the full background and the sends outside the window are reported separately."""

    def test_every_planned_request_of_both_sides_is_required(self):
        for side in E.SIDES:
            for order, slot in enumerate(SC.PLANNED_SLOTS, 1):
                with self.subTest(side=side, order=order):
                    p = pair(ev(build(drop_req={(side, slot)})))
                    self.assertEqual(p[f"planned_norm_{side}"], "unknown")
                    self.assertEqual(p["planned_missing"], [RQ[side][order - 1]])
                    self.assertEqual(p["pair_outcome"], "unknown")

    def test_background_and_outside_sends_reported_separately(self):
        p = pair(ev(build(lat={("regular", 5): 150 * MS, ("additional", 36): 300 * MS})))
        self.assertEqual((p["pair_outcome"], p["background_norm_block"]), ("success", "violated"))
        self.assertEqual(len(p["outside_window_summary"]["scheduled_after_window"]), 2)
        self.assertEqual(p["outside_window_summary"]["planned_in_window_sent_outside"], [])


class DelayedSend31(unittest.TestCase):
    """Message 29: inclusion judged by sent_perf_ns, schedule kept separately; the reverse case."""

    def test_planned_slot_24_sent_at_window_end_with_fast_answer(self):
        j = build(sent_shift={("additional", 24): 1200 * MS - 10_000})
        r = meter_req(j, "additional", 24)
        self.assertEqual((r["event"], r["sent_perf_ns"] - M0), ("request_outside_window", 3500 * MS))
        res = ev(j)
        p = pair(res)
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        self.assertEqual(p["outside_window_summary"]["planned_in_window_sent_outside"], [RQ["additional"][3]])
        v = next(x for x in p["outside_window_records"] if x["request_id"] == RQ["additional"][3])
        self.assertEqual((v["class"], v["counted_outside_because"]), ("within", "planned in window, sent outside window"))
        self.assertEqual((p["planned_norm_additional"], p["background_norm_additional"], p["pair_outcome"]),
                         ("unknown", "unknown", "unknown"))

    def test_slot_33_of_the_3300_window_sent_at_3300_or_3301_ms(self):
        for shift, inside in ((100 * MS - 10_000, False), (101 * MS - 10_000, False), (100 * MS - 10_001, True)):
            with self.subTest(shift=shift):
                res = ev(build(window_ms=3300, mode="wire56-3300", session_at=3200 * MS,
                               sent_shift={("regular", 33): shift}))
                p = pair(res)
                self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
                self.assertEqual(p["outside_window_summary"]["scheduled_in_window_sent_outside"],
                                 [] if inside else [AD.unplanned_key(IDS["regular"]["task"], 33)])
                self.assertEqual(p["background_norm_regular"], "held" if inside else "unknown")

    def test_record_type_must_follow_the_actual_send(self):
        j = build(sent_shift={("regular", 35): 150 * MS})
        meter_req(j, "regular", 35)["event"] = "request"
        res = ev(j)
        self.assertEqual(kinds(res), ["window"])
        self.assertEqual(pair(res)["background_norm_regular"], "unknown")

    def test_answer_after_window_end_counts_in_the_window(self):
        j = build(sent_shift={("additional", 24): 1170 * MS}, lat={("additional", 24): 45 * MS})
        res = ev(j)
        rec = task(res, "additional")["norm"]["planned"]["recorded"][3]
        self.assertEqual(rec["request_id"], RQ["additional"][3])
        self.assertLess(rec["sent_since_window_start_ns"], 3500 * MS)
        self.assertGreater(rec["answered_after_window_end_ns"], 0)
        p = pair(res)
        self.assertEqual(p["outside_window_summary"]["sent_inside_answered_after_window_end"], [RQ["additional"][3]])
        self.assertEqual((p["planned_norm_additional"], p["background_norm_additional"], p["pair_outcome"]),
                         ("held", "held", "success"))

    def test_request_recorded_after_block_close_is_an_integrity_failure(self):
        j = build(sent_shift={("additional", 24): 1170 * MS}, lat={("additional", 24): 45 * MS})
        m = j["meter-m.jsonl"]
        bc = next(r for r in m if r["event"] == "block_close")
        r = meter_req(j, "additional", 24)
        m.remove(bc)
        m.insert(m.index(r), bc)
        bc["perf_ns"] = bc["mono_ns"] = r["perf_ns"] - 1
        for i, x in enumerate(m, 1):
            x["seq"] = i
        res = ev(j)
        self.assertIn("join", kinds(res))
        self.assertEqual(pair(res)["planned_missing"], [RQ["additional"][3]])
        self.assertNotEqual(pair(res)["pair_outcome"], "success")

    def test_schedule_marks_checked(self):
        j = build()
        meter_req(j, "regular", 4)["scheduled_perf_ns"] += 1
        self.assertEqual(sorted(ev(j)["integrity"]["failures"][0]["fields"]), ["scheduled_perf_ns"])
        j = build()
        meter_req(j, "regular", 4)["scheduled_in_window"] = False
        self.assertEqual(sorted(ev(j)["integrity"]["failures"][0]["fields"]), ["scheduled_in_window"])
        j = build()
        r = meter_req(j, "regular", 4)
        r["scheduled_perf_ns"] = r["thread_perf_ns"] + 1
        self.assertIn("window", kinds(ev(j)))


class Placement31(unittest.TestCase):
    """Message 28: the evidence kind is built from the mode and the placement declared at launch."""

    LABELS = {"coordinator": "CTRL", "recipient": "INTERNAL", "meter": "MTD-CONTROLLER", "service": "DMZ"}

    def remote(self, j, labels, node_labels=None):
        rs = find(j, "coordinator.jsonl", lambda r: r["event"] == "run_start")
        rs["deployment"] = "remote"
        rs["placement"] = {"deployment": "remote", "hosts": labels}
        node_labels = node_labels or labels
        j["coordinator.jsonl"][0]["host_label"] = labels["coordinator"]
        for name, role in (("recipient-r.jsonl", "recipient"), ("meter-m.jsonl", "meter"),
                           ("service-s.jsonl", "service")):
            if name in j:
                j[name][0]["host_label"] = node_labels[role]
        for r in j["coordinator.jsonl"]:
            if r["event"] == "role_hello":
                r["host_label"] = labels[r["node_role"]]

    def test_local_loopback(self):
        res = ev(build())
        self.assertEqual(res["evidence_kind"], "проверка программ на одном компьютере через петлевой интерфейс "
                                               "127.0.0.1; режим controls-3500 (репетиция контролей, окно 3500 мс) (не опыт)")

    def test_remote_kind_from_labels_never_loopback_text(self):
        j = build(window_ms=3300, mode="wire56-3300", session_at=3200 * MS)
        self.remote(j, self.LABELS)
        res = ev(j)
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        self.assertEqual(res["evidence_kind"],
                         "проверка программ на узлах с метками, заданными при запуске (получатель — INTERNAL, "
                         "измеритель — MTD-CONTROLLER, тестовая служба — DMZ, координатор и клиенты — CTRL); "
                         "режим wire56-3300 (настройки совместной серии, окно 3300 мс) (не опыт)")
        self.assertNotIn("127.0.0.1", res["evidence_kind"])

    def test_node_label_differs_from_placement(self):
        j = build()
        self.remote(j, self.LABELS, {**self.LABELS, "meter": "DMZ"})
        res = ev(j)
        self.assertEqual(kinds(res), ["placement"])
        self.assertEqual(pair(res)["planned_norm_block"], "unknown")

    def test_malformed_placement_refuses_the_recount(self):
        for hosts, deployment in (({**self.LABELS, "meter": "10.0.0.1"}, "remote"),
                                  ({**self.LABELS, "meter": "host:22"}, "remote"),
                                  ({k: v for k, v in self.LABELS.items() if k != "service"}, "remote"),
                                  (self.LABELS, "local-loopback")):
            with self.subTest(hosts=hosts, deployment=deployment):
                j = build()
                self.remote(j, self.LABELS)
                find(j, "coordinator.jsonl", lambda r: r["event"] == "run_start")["placement"] = {
                    "deployment": deployment, "hosts": hosts}
                with self.assertRaises(E.JoinError):
                    ev(j)

    def test_parse_placement_and_labels(self):
        self.assertEqual(SC.parse_placement("meter=M,service=S,recipient=R,coordinator=C"),
                         {"coordinator": "C", "recipient": "R", "meter": "M", "service": "S"})
        for bad in ("meter=M,service=S,recipient=R", "meter=10.1.1.1,service=S,recipient=R,coordinator=C",
                    "meter=M,meter=N,service=S,recipient=R,coordinator=C", None):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                SC.parse_placement(bad)

    def test_runner_refuses_remote_without_placement_and_local_with_it(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("STAND_")}
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, env, clear=True):
            with redirect_stderr(io.StringIO()):
                self.assertEqual(RC.main([str(Path(d) / "x"), "--mode", MODE, "--remote"]), 2)
                self.assertEqual(RC.main([str(Path(d) / "y"), "--mode", MODE, "--placement",
                                          "coordinator=A,recipient=B,meter=C,service=D"]), 2)
            self.assertEqual(os.listdir(d), [])


class JointSeries31(unittest.TestCase):
    """Message 28: settings of the joint series (mode wire56-3300) kept apart from the 3500 ms rehearsals."""

    def w(self, **kw):
        return build(window_ms=3300, mode="wire56-3300", **{"session_at": 3200 * MS, **kw})

    def test_mode_settings(self):
        res = ev(self.w())
        self.assertEqual({k: res["mode_settings"][k] for k in ("purpose", "window_ms", "deadline_ms")},
                         {"purpose": "joint-series", "window_ms": 3300, "deadline_ms": 3000})
        self.assertEqual(res["declared_mode"]["window_ns"], 3300 * MS)
        self.assertEqual(ev(build())["mode_settings"]["purpose"], "rehearsal")

    def test_meter_must_still_work_when_supervision_ends(self):
        self.assertEqual(pair(ev(self.w(session_at=3300 * MS - 1)))["overlap"]["state"], "confirmed")
        p = pair(ev(self.w(session_at=3300 * MS)))
        self.assertEqual((p["overlap"]["state"], p["pair_outcome"]), ("gap", "unknown"))

    def test_ready_before_both_opens_and_both_coverages_before_the_check(self):
        self.assertEqual(pair(ev(self.w(ready_first=False)))["overlap"]["state"], "gap")
        self.assertEqual(pair(ev(self.w(confirm=("regular",))))["overlap"]["state"], "gap")
        self.assertEqual(pair(ev(self.w()))["pair_outcome"], "success")


SUBRUNS31 = (("controls-3500", 0), ("sends-3500", 0), ("wire56-3300", 0), ("tamper/a", 3), ("tamper/b", 3),
             ("tamper/c1", 3), ("tamper/c2", 3), ("tamper/d", 3))


class StoredV31(unittest.TestCase):
    def setUp(self):
        if not (RUN_DIR / "sends-3500" / "evaluation.json").is_file():
            self.skipTest("stand/controls_run_v3/sends-3500 is not present")

    def test_recount_command_reproduces_every_stored_evaluation(self):
        for sub, code in SUBRUNS31:
            with self.subTest(sub=sub), tempfile.TemporaryDirectory() as t:
                out = Path(t) / "ev.json"
                r = subprocess.run(PY + [str(STAND / "evaluate_v3.py"), str(RUN_DIR / sub), "--out", str(out)],
                                   capture_output=True, text=True, encoding="utf-8")
                self.assertEqual(r.returncode, code, r.stderr)
                self.assertEqual(out.read_bytes(), (RUN_DIR / sub / "evaluation.json").read_bytes())

    def test_stored_journals_are_version_3_1(self):
        for sub in ("controls-3500", "sends-3500", "wire56-3300"):
            for p in (RUN_DIR / sub / "journals").glob("*.jsonl"):
                first = json.loads(p.read_text(encoding="utf-8").splitlines()[0])
                self.assertEqual((first["journal_format"], first["mode"], first["host_label"]),
                                 ("stand-v3.1", "wire56-3300" if sub == "wire56-3300" else "controls-3500", "loopback"))

    def test_sends_expected_results_and_marks(self):
        d = RUN_DIR / "sends-3500"
        ev_ = json.loads((d / "evaluation.json").read_text(encoding="utf-8"))
        scen = json.loads((d / "scenario.json").read_text(encoding="utf-8"))
        self.assertEqual((d / "scenario.json").read_bytes(), (STAND / "scenario_sends_v3.json").read_bytes())
        checks = RC.check_expectations(ev_, scen)
        self.assertTrue(checks and all(c["ok"] for c in checks), [c for c in checks if not c["ok"]])
        self.assertEqual(json.loads((d / "expectations.json").read_text(encoding="utf-8"))["checks"],
                         json.loads(json.dumps(checks)))
        p = {x["control"]: x for x in ev_["pairs"]}
        self.assertEqual(sorted(p), ["S1", "S2"])
        s1 = next(v for v in p["S1"]["outside_window_records"] if v["planned"])
        self.assertGreaterEqual(s1["sent_after_window_end_ns"], 0)
        self.assertGreaterEqual(s1["sent_after_scheduled_ns"], 1200 * MS)
        recs = [json.loads(x) for f in (d / "journals").glob("meter-*.jsonl")
                for x in f.read_text(encoding="utf-8").splitlines()]
        r = next(x for x in recs if x["event"].startswith("request") and x["request_id"] == s1["request_id"])
        self.assertLess(r["thread_perf_ns"] - r["scheduled_perf_ns"], 100 * MS)         # the thread started on time,
        self.assertGreaterEqual(r["sent_perf_ns"] - r["scheduled_perf_ns"], 1200 * MS)   # the send is the real one
        self.assertEqual(len(p["S2"]["outside_window_summary"]["sent_inside_answered_after_window_end"]), 1)
        for x in ("controls-3500", "sends-3500", "wire56-3300"):
            ev_x = json.loads((RUN_DIR / x / "evaluation.json").read_text(encoding="utf-8"))
            self.assertIn("через петлевой интерфейс 127.0.0.1", ev_x["evidence_kind"])
            self.assertTrue(ev_x["integrity"]["accepted"])
            self.assertEqual(ev_x["context"]["meter_ids_without_service_answer"], 0)

    def test_c7_break_reason_code_and_count(self):
        ev_ = json.loads((RUN_DIR / "controls-3500" / "evaluation.json").read_text(encoding="utf-8"))
        br = [b for b in ev_["recipient_clock_breaks"] if b["unexplained"]]
        self.assertEqual([(b["reason_code"], b["tasks_on_clock"], b["negative_outcomes_made_unknown"],
                           b["affected_tasks"]) for b in br], [("unexplained_successor", 2, 1, ["C7/additional"])])
        a7 = next(t for t in ev_["tasks"] if t["control"] == "C7" and t["side"] == "additional")
        self.assertEqual(a7["reason_code"], "unexplained_successor")

    def test_all_tamper_variants_hold_and_differ_only_in_named_records(self):
        rep = json.loads((RUN_DIR / "tamper" / "tamper_results.json").read_text(encoding="utf-8"))
        self.assertTrue(rep["all_checks_hold"])
        self.assertEqual(sorted(rep["variants"]), ["a", "b", "c1", "c2", "d"])
        src = RUN_DIR / "controls-3500" / "journals"
        for name, v in rep["variants"].items():
            self.assertTrue(all(c["ok"] for c in v["checks"]), name)
            self.assertEqual(v["pairs"].get("C3"), "unknown", name)     # success elsewhere is withdrawn
            changed = {c["event_id"] for c in v["changes"]}
            diff = set()
            for p in src.glob("*.jsonl"):
                a = p.read_text(encoding="utf-8").splitlines()
                b = (RUN_DIR / "tamper" / name / "journals" / p.name).read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(a), len(b))
                diff |= {f"{json.loads(x)['clock_id']}:{json.loads(x)['seq']}" for x, y in zip(a, b) if x != y}
            self.assertEqual(diff, changed, name)
        self.assertEqual(rep["variants"]["c1"]["changes"][0]["fields"],
                         {"event": {"original": "part", "tampered": "part_typo"}})
        self.assertEqual(rep["variants"]["c2"]["changes"][0]["fields"],
                         {"event": {"original": "part", "tampered": "heartbeat"}})
        d = rep["variants"]["d"]["changes"][0]["fields"]
        self.assertEqual(d["latency_ns"]["tampered"], -100)
        self.assertEqual(d["answered_perf_ns"]["original"] - d["answered_perf_ns"]["tampered"] - 100,
                         d["latency_ns"]["original"])
        self.assertEqual((d["class"], d["violation"]), ({"original": "exceeded", "tampered": "within"},
                                                         {"original": True, "tampered": False}))

    def test_sends_journals_carry_no_side_or_control(self):
        for p in (RUN_DIR / "sends-3500" / "journals").glob("*.jsonl"):
            if p.name.split("-")[0] in ("recipient", "meter", "service", "client"):
                text = p.read_text(encoding="utf-8")
                for word in ("regular", "additional", '"side"', '"control"', '"S1"', '"S2"'):
                    self.assertNotIn(word, text, p.name)


class ProcessesV31(unittest.TestCase):
    def setUp(self):
        if not can_bind():
            self.skipTest("cannot bind 127.0.0.1 here; live runs not executed")

    def test_live_meter_records_the_real_send_of_delayed_requests(self):
        """Astra's example (message 29) on a live meter, window 3300 ms: planned order 4 (slot 24, 2300 ms) delayed
        1000 ms and the unplanned slot 33 (3200 ms) delayed 100 ms are both sent at or after the window end."""
        with tempfile.TemporaryDirectory() as d:
            ps, sa = start_node("service", d, "wire56-3300")
            pm, ma = start_node("meter", d, "wire56-3300", {"STAND_SERVICE_ADDR": sa})
            try:
                block, _ = wire56_pair()
                m = SC.parse_addr(ma)
                t = block["tasks"][0]
                late = {t["request_ids"][3]: 1000, AD.unplanned_key(t["task"], 33): 100}
                for rid, ms in late.items():
                    self.assertEqual(SC.call(m, {"type": "delay_send", "request_id": rid, "delay_ms": ms})["status"], "ok")
                self.assertEqual(SC.call(m, block)["status"], "ready")
                done = SC.call(m, {"type": "await_block_end", "run_id": block["run_id"], "block": block["block"],
                                   "timeout_ms": 10000}, timeout=15)
                self.assertEqual(done["status"], "done")
                for a in (m, SC.parse_addr(sa)):
                    SC.call(a, {"type": "stop"})
                for p in (pm, ps):
                    p.wait(timeout=15)
            finally:
                for p in (pm, ps):
                    end(p)
            recs = [json.loads(x) for f in Path(d).glob("meter-*.jsonl") for x in f.read_text(encoding="utf-8").splitlines()]
            bo = next(r for r in recs if r["event"] == "block_open")
            close = next(r for r in recs if r["event"] == "block_close")
            for rid, ms in late.items():
                r = next(x for x in recs if x["event"].startswith("request") and x["request_id"] == rid)
                self.assertTrue(any(x["event"] == "send_delay_set" and x["request_id"] == rid for x in recs))
                self.assertEqual((r["event"], r["scheduled_in_window"]), ("request_outside_window", True))
                self.assertGreaterEqual(r["sent_perf_ns"] - r["scheduled_perf_ns"], ms * MS)
                self.assertGreaterEqual(r["sent_perf_ns"], bo["perf_ns"] + bo["duration_ns"])
                self.assertLess(r["seq"], close["seq"])
            others = [r for r in recs if r["event"] == "request"]
            self.assertTrue(all(bo["perf_ns"] <= r["sent_perf_ns"] < bo["perf_ns"] + bo["duration_ns"] for r in others))
            self.assertEqual(len(others), 2 * 33 - 2)

    def test_live_delayed_send_controls(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            r = subprocess.run(PY + [str(STAND / "run_controls_v3.py"), str(out), "--mode", MODE,
                                     "--scenario", str(STAND / "scenario_sends_v3.json")],
                               capture_output=True, text=True, encoding="utf-8", timeout=200)
            self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
            ev_ = json.loads((out / "evaluation.json").read_text(encoding="utf-8"))
            self.assertEqual({p["control"]: (p["planned_norm_block"], p["pair_outcome"]) for p in ev_["pairs"]},
                             {"S1": ("unknown", "unknown"), "S2": ("held", "success")})


class Message30(unittest.TestCase):
    """Codex message 30: three changes to a copy of the stored W1 journals must not keep a success."""

    W1 = STAND / "controls_run_v3" / "wire56-3300"

    def setUp(self):
        if not (self.W1 / "evaluation.json").is_file():
            self.skipTest("stand/controls_run_v3/wire56-3300 is not present")
        self.tmp = tempfile.TemporaryDirectory()
        self.copy = Path(self.tmp.name) / "w1"
        (self.copy / "journals").mkdir(parents=True)
        for f in (self.W1 / "journals").iterdir():
            (self.copy / "journals" / f.name).write_bytes(f.read_bytes())
        for name in ("scenario.json", "wire56_messages.jsonl", "expectations.json"):
            if (self.W1 / name).is_file():
                (self.copy / name).write_bytes((self.W1 / name).read_bytes())

    def tearDown(self):
        self.tmp.cleanup()

    def _edit_seq_49(self, change):
        """The record Codex changed in his copy of W1 (meter seq=49, slot 24) has the same place in this W1:
        meter seq 49, req_seq 24, planned_order 4."""
        meter = next((self.copy / "journals").glob("meter-*.jsonl"))
        rows = [json.loads(x) for x in meter.read_text(encoding="utf-8").splitlines()]
        hit = [r for r in rows if r["seq"] == 49]
        self.assertEqual([(r["event"], r["req_seq"], r["planned_order"]) for r in hit], [("request", 24, 4)])
        change(hit[0])
        meter.write_text("".join(json.dumps(r, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
                                 for r in rows), encoding="utf-8", newline="\n")

    def _evaluate(self):
        out = Path(self.tmp.name) / "ev.json"
        r = subprocess.run(PY + [str(STAND / "evaluate_v3.py"), str(self.copy), "--out", str(out)],
                           capture_output=True, text=True, encoding="utf-8")
        return r.returncode, json.loads(out.read_text(encoding="utf-8"))

    def test_baseline_copy_is_a_success(self):
        code, res = self._evaluate()
        self.assertEqual((code, res["integrity"]["accepted"]), (0, True))
        self.assertEqual([p["pair_outcome"] for p in res["pairs"]], ["success"])

    def test_answer_after_the_record_write(self):
        def change(r):
            r["answered_perf_ns"] = r["perf_ns"] + 1
            r["latency_ns"] = r["answered_perf_ns"] - r["sent_perf_ns"]
        self._edit_seq_49(change)
        code, res = self._evaluate()
        self.assertEqual((code, res["integrity"]["accepted"]), (3, False))
        self.assertNotIn("success", [p["pair_outcome"] for p in res["pairs"]])

    def test_negative_wall_clock_mark(self):
        self._edit_seq_49(lambda r: r.__setitem__("wall_utc_ns", -1))
        code, res = self._evaluate()
        self.assertEqual((code, res["integrity"]["accepted"]), (3, False))
        self.assertNotIn("success", [p["pair_outcome"] for p in res["pairs"]])

    def test_missing_service_journal(self):
        for f in (self.copy / "journals").glob("service-*.jsonl"):
            f.unlink()
        code, res = self._evaluate()
        self.assertEqual((code, res["integrity"]["accepted"]), (3, False))
        self.assertEqual([(f["kind"], f["detail"]) for f in res["integrity"]["failures"]],
                         [("service_journal_missing", "no service journal: 0 of 68 requests recorded as answered 'ok' "
                                                      "are confirmed by a service")])
        self.assertEqual([(p["pair_outcome"], p["pair_outcome_without_service_checks"], p["success_unverified"])
                          for p in res["pairs"]], [("unknown", "success", True)])
        sc_ = res["service_confirmation"]
        self.assertEqual((sc_["status"], sc_["ok_requests"], sc_["ok_requests_confirmed_once"],
                          len(sc_["ok_requests_without_service_answer"])), ("service_journal_missing", 68, 0, 68))


class Message30Synthetic(unittest.TestCase):
    """Message 30, case 3 on built journals: 'ok' answers of the meter need a service journal."""

    def test_no_service_journal_at_all(self):
        res = ev(build(service=False))
        self.assertEqual(kinds(res), ["service_journal_missing"])
        self.assertEqual(res["service_confirmation"]["status"], "service_journal_missing")
        self.assertFalse(res["integrity"]["accepted"])
        self.assertNotEqual(pair(res)["planned_norm_block"], "held")
        self.assertNotEqual(pair(res)["pair_outcome"], "success")

    def test_journal_of_a_service_the_coordinator_met_is_missing(self):
        j = build()
        hello_t = {**HELLO_S, "node_role": "service", "node_clock_id": "service-t"}
        coord_insert(j, "role_hello", "role_hello", hello_t)
        res = ev(j)
        self.assertEqual(kinds(res), ["service_journal_missing"])
        self.assertTrue(any("service journal of service-t (registered before the block started) is missing"
                            in f["detail"] for f in res["integrity"]["failures"]))
        self.assertNotEqual(pair(res)["pair_outcome"], "success")

    def test_service_journal_present_keeps_the_success(self):
        res = ev(build())
        self.assertTrue(res["integrity"]["accepted"])
        self.assertEqual(pair(res)["pair_outcome"], "success")
        self.assertEqual((pair(res)["pair_outcome_without_service_checks"], pair(res)["success_unverified"]),
                         ("success", False))
        sc_ = res["service_confirmation"]
        self.assertEqual(sc_["status"], "each_ok_request_confirmed_once")
        self.assertEqual(sc_["ok_requests_confirmed_once"], sc_["ok_requests"])


class Message31(unittest.TestCase):
    """Codex message 31: the loss of one service record and the loss of the whole service journal are told apart;
    every request answered 'ok' has exactly one meter record and exactly one service answer with its request_id."""

    W1 = STAND / "controls_run_v3" / "wire56-3300"

    def setUp(self):
        if not (self.W1 / "evaluation.json").is_file():
            self.skipTest("stand/controls_run_v3/wire56-3300 is not present")
        self.logs, _ = E.load_dir(self.W1)

    def copy(self):
        return json.loads(json.dumps(self.logs))

    @staticmethod
    def service(logs):
        (name,) = [k for k in logs if k.startswith("service-")]
        return logs[name]

    def test_stored_w1_each_ok_request_confirmed_once(self):
        res = E.evaluate_journals(self.copy())
        sc_ = res["service_confirmation"]
        self.assertEqual((sc_["status"], sc_["ok_requests"], sc_["ok_requests_confirmed_once"]),
                         ("each_ok_request_confirmed_once", 68, 68))
        self.assertEqual(sc_["request_ids_answered_more_than_once"], [])

    def test_one_service_answer_lost_is_not_a_lost_journal(self):
        logs = self.copy()
        svc = self.service(logs)
        i = next(n for n, r in enumerate(svc) if r["event"] == "answer")
        rid = svc[i]["request_id"]
        del svc[i]
        for n, r in enumerate(svc, 1):
            r["seq"] = n
        res = E.evaluate_journals(logs)
        self.assertEqual(kinds(res), ["service_answer"])
        sc_ = res["service_confirmation"]
        self.assertEqual((sc_["status"], sc_["ok_requests_without_service_answer"], sc_["ok_requests_confirmed_once"]),
                         ("answers_missing_or_repeated", [rid], 67))
        self.assertEqual((pair(res)["pair_outcome"], pair(res)["success_unverified"]), ("unknown", True))

    def test_repeated_service_answer_with_its_own_seq(self):
        logs = self.copy()
        svc = self.service(logs)
        dup = json.loads(json.dumps(next(r for r in svc if r["event"] == "answer")))
        dup.update(seq=svc[-1]["seq"] + 1, perf_ns=svc[-1]["perf_ns"] + 1000, mono_ns=svc[-1]["mono_ns"],
                   wall_utc_ns=svc[-1]["wall_utc_ns"])
        svc.append(dup)
        res = E.evaluate_journals(logs)
        self.assertEqual(kinds(res), ["service_answer"])
        sc_ = res["service_confirmation"]
        self.assertEqual((sc_["status"], sc_["ok_requests_with_repeated_service_answer"],
                          sc_["request_ids_answered_more_than_once"]),
                         ("answers_missing_or_repeated", [dup["request_id"]], [dup["request_id"]]))
        self.assertEqual(pair(res)["pair_outcome"], "unknown")

    def test_codex_duplicate_copy_with_the_same_seq(self):
        logs = self.copy()
        svc = self.service(logs)
        svc.append(json.loads(json.dumps(next(r for r in svc if r["event"] == "answer"))))
        res = E.evaluate_journals(logs)
        self.assertEqual(kinds(res), ["sequence", "service_answer"])
        self.assertEqual(pair(res)["pair_outcome"], "unknown")
        # the same-seq copy also breaks the service journal's sequence, so the success is not merely unverified
        self.assertFalse(pair(res)["success_unverified"])

    def test_repeated_meter_record_of_one_request(self):
        logs = self.copy()
        (mname,) = [k for k in logs if k.startswith("meter-")]
        m = logs[mname]
        i = next(n for n, r in enumerate(m) if r["seq"] == 49)
        dup = json.loads(json.dumps(m[i]))
        m.insert(i + 1, dup)
        for n, r in enumerate(m, 1):
            r["seq"] = n
        res = E.evaluate_journals(logs)
        self.assertIn("join", kinds(res))
        self.assertTrue(any(f["detail"] == f"repeated request_id {dup['request_id']}"
                            for f in res["integrity"]["failures"]))
        self.assertEqual((pair(res)["pair_outcome"], pair(res)["success_unverified"]), ("unknown", False))

    def test_whole_journal_lost(self):
        logs = self.copy()
        del logs[next(k for k in logs if k.startswith("service-"))]
        res = E.evaluate_journals(logs)
        self.assertEqual(kinds(res), ["service_journal_missing"])
        self.assertEqual(res["service_confirmation"]["ok_requests_confirmed_once"], 0)
        self.assertEqual((pair(res)["pair_outcome"], pair(res)["pair_outcome_without_service_checks"],
                          pair(res)["success_unverified"]), ("unknown", "success", True))

    def test_replay_program_on_this_revision(self):
        r = subprocess.run(PY + [str(STAND / "replay_faults_w1.py"), str(STAND)], capture_output=True, text=True,
                           encoding="utf-8", timeout=300)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        rows = {d["case"]: d for d in map(json.loads, r.stdout.splitlines())}
        self.assertEqual(sorted(rows), sorted(("none", "answer_after_record", "wall_utc_minus_1",
                                               "service_journal_removed", "one_service_answer_removed",
                                               "service_answer_repeated_own_seq", "service_answer_repeated_same_seq",
                                               "meter_record_repeated", "service_registration_removed",
                                               "slot_24_answer_moved_to_unregistered_journal",
                                               "all_answers_moved_to_unregistered_journal")))
        self.assertEqual(rows["none"]["pairs"], ["success"])
        self.assertEqual({c: d["pairs"] for c, d in rows.items() if c != "none"},
                         {c: ["unknown"] for c in rows if c != "none"})
        self.assertEqual(sorted(c for c, d in rows.items() if d["success_unverified"] == [True]),
                         ["all_answers_moved_to_unregistered_journal", "one_service_answer_removed",
                          "service_answer_repeated_own_seq", "service_journal_removed",
                          "service_registration_removed", "slot_24_answer_moved_to_unregistered_journal"])

    def test_synthetic_one_answer_skipped(self):
        j = build(service=False)
        ok = sorted(r["request_id"] for r in j["meter-m.jsonl"] if r["event"] == "request" and r["status"] == "ok")
        add_service(j, skip=(ok[0],))
        res = ev(j)
        self.assertEqual(kinds(res), ["service_answer"])
        self.assertEqual(res["service_confirmation"]["ok_requests_without_service_answer"], [ok[0]])


class Message32(unittest.TestCase):
    """Codex message 32: only a service the coordinator registered (role_hello) confirms an 'ok' answer;
    answers in the journal of an unregistered service clock are counted separately and confirm nothing."""

    W1 = STAND / "controls_run_v3" / "wire56-3300"

    def setUp(self):
        if not (self.W1 / "evaluation.json").is_file():
            self.skipTest("stand/controls_run_v3/wire56-3300 is not present")
        sys.path.insert(0, str(STAND))
        import replay_faults_w1 as R
        self.R = R
        self.logs, _ = E.load_dir(self.W1)

    def forged(self, case):
        return E.evaluate_journals(self.R.forge(self.logs, case))

    def test_unchanged_copy_is_a_confirmed_success(self):
        res = E.evaluate_journals(json.loads(json.dumps(self.logs)))
        sc_ = res["service_confirmation"]
        self.assertEqual((pair(res)["pair_outcome"], sc_["status"], sc_["ok_requests_confirmed_once"],
                          sc_["service_journals_unregistered"], sc_["answers_in_unregistered_journals"]),
                         ("success", "each_ok_request_confirmed_once", 68, [], 0))

    def test_registration_removed(self):
        res = self.forged("service_registration_removed")
        sc_ = res["service_confirmation"]
        self.assertEqual(kinds(res), ["service_unregistered"])
        self.assertEqual((sc_["status"], sc_["ok_requests_confirmed_once"], sc_["answers_in_unregistered_journals"]),
                         ("service_unregistered", 0, 68))
        self.assertEqual((pair(res)["pair_outcome"], pair(res)["success_unverified"]), ("unknown", True))

    def test_slot_24_answer_in_an_unregistered_journal(self):
        res = self.forged("slot_24_answer_moved_to_unregistered_journal")
        sc_ = res["service_confirmation"]
        (row,) = [r for k in self.logs if k.startswith("meter-") for r in self.logs[k] if r["seq"] == 49]
        self.assertEqual(kinds(res), ["service_answer"])
        self.assertEqual((sc_["ok_requests_confirmed_once"], sc_["answers_in_unregistered_journals"],
                          sc_["ok_requests_answered_only_in_unregistered_journals"],
                          sc_["service_journals_unregistered"]),
                         (67, 1, [row["request_id"]], [self.R.UNREGISTERED_CLOCK]))
        self.assertTrue(any("only in the journal of an unregistered service" in f["detail"]
                            for f in res["integrity"]["failures"]))
        self.assertEqual((pair(res)["pair_outcome"], pair(res)["success_unverified"]), ("unknown", True))

    def test_all_answers_in_an_unregistered_journal(self):
        res = self.forged("all_answers_moved_to_unregistered_journal")
        sc_ = res["service_confirmation"]
        self.assertEqual(kinds(res), ["service_answer"])
        self.assertEqual((sc_["ok_requests_confirmed_once"], sc_["answers_in_unregistered_journals"],
                          len(sc_["ok_requests_answered_only_in_unregistered_journals"])), (0, 68, 68))
        self.assertEqual((pair(res)["pair_outcome"], pair(res)["success_unverified"]), ("unknown", True))

    def test_foreign_copy_is_counted_apart_and_does_not_confirm(self):
        logs = json.loads(json.dumps(self.logs))
        (name,) = [k for k in logs if k.startswith("service-")]
        svc = logs[name]
        start = json.loads(json.dumps(next(r for r in svc if r["event"] == "start")))
        answer = json.loads(json.dumps(next(r for r in svc if r["event"] == "answer")))
        close = json.loads(json.dumps(next(r for r in svc if r["event"] == "close")))
        foreign = [start, answer, close]
        for n, r in enumerate(foreign, 1):
            r["clock_id"], r["seq"] = self.R.UNREGISTERED_CLOCK, n
        logs[self.R.UNREGISTERED_CLOCK + ".jsonl"] = foreign
        res = E.evaluate_journals(logs)
        sc_ = res["service_confirmation"]
        self.assertEqual((sc_["ok_requests_confirmed_once"], sc_["answers_in_unregistered_journals"],
                          sc_["ok_requests_answered_only_in_unregistered_journals"]), (68, 1, []))
        self.assertEqual(pair(res)["pair_outcome"], "success")

    def test_service_journals_are_listed_as_confirmation_journals(self):
        res = E.evaluate_journals(json.loads(json.dumps(self.logs)))
        self.assertNotIn("journals_context_only", res)
        self.assertTrue(any(n.startswith("journals/service-") for n in res["journals_used_for_confirmation"]))


class _StoredV33(unittest.TestCase):
    """Helpers on copies of the stored run of version 3.3 (no tests here)."""

    RUN = STAND / "controls_run_v33" / "controls-3500"
    V32 = STAND / "controls_run_v32" / "controls-3500"

    def setUp(self):
        if not (self.RUN / "evaluation.json").is_file():
            self.skipTest("stand/controls_run_v33/controls-3500 is not present")
        self.logs, _ = E.load_dir(self.RUN)
        co = self.logs["coordinator.jsonl"]
        self.block_of = {r["control"]: r["block"] for r in co if r["event"] == "declare_block"}
        (self.sname,) = [k for k in self.logs if k.startswith("service-")]
        (self.mname,) = [k for k in self.logs if k.startswith("meter-")]
        self.n_ok = sum(1 for r in self.logs[self.mname]
                        if r["event"] in ("request", "request_outside_window") and r["status"] == "ok")

    def copy(self):
        return json.loads(json.dumps(self.logs))

    @staticmethod
    def rows(res):
        return {b["control"]: b for b in res["prefix"]["blocks"]}

    @staticmethod
    def outcome(res, control):
        return next(p for p in res["pairs"] if p["control"] == control)

    def ok_ids(self, control):
        b = self.block_of[control]
        return [r["request_id"] for r in self.logs[self.mname]
                if r["event"] in ("request", "request_outside_window") and r["status"] == "ok" and r["block"] == b]

    def insert_answer(self, logs, at_request, copy_request):
        """One more service answer carrying copy_request, right after the answer of at_request. The service
        journal is renumbered and every boundary the coordinator confirmed for that clock behind the insertion
        moves with it, as if the record had been there when the boundaries were taken."""
        svc = logs[self.sname]
        i = next(n for n, r in enumerate(svc) if r["event"] == "answer" and r["request_id"] == at_request)
        pos = svc[i]["seq"] + 1
        svc.insert(i + 1, dict(svc[i], request_id=copy_request))
        for n, r in enumerate(svc, 1):
            r["seq"] = n
        for r in logs["coordinator.jsonl"]:
            if r["event"] == "cut_ack" and r["node_clock_id"] == svc[0]["clock_id"] and r["cut_seq"] >= pos:
                r["cut_seq"] += 1
        return logs


class Prefix38(_StoredV33):
    """Codex messages 37 and 38: the preliminary outcome of each block on the prefix whose boundaries every source
    confirmed to the coordinator before that block's end (stand v3.3, controls_run_v33/controls-3500). The outcome
    of the series and its acceptance stay strict; the controls of message 38 are built on copies of the stored run."""

    def test_stored_run_and_its_recount(self):
        res = E.evaluate_journals(self.copy())
        rows = self.rows(res)
        self.assertEqual((res["journal_format"], res["integrity"]["accepted"]), ("stand-v3.3", True))
        self.assertEqual({c: r["status"] for c, r in rows.items()},
                         {"C1": "confirmed", "C2": "boundary_not_confirmed", "C3": "confirmed", "C4": "confirmed",
                          "C5": "confirmed", "C6": "confirmed", "C7": "boundary_not_confirmed"})
        for c, r in rows.items():          # where every boundary is confirmed the preliminary outcome is the final one
            if r["status"] == "confirmed":
                self.assertEqual(r["pair_outcome_prefix"], self.outcome(res, c)["pair_outcome"], c)
        n3 = len(self.ok_ids("C3"))
        self.assertEqual((rows["C3"]["pair_outcome_prefix"], rows["C3"]["confirmed_once_in_block"],
                          rows["C3"]["ok_requests_in_block"], rows["C3"]["earlier_blocks_without_confirmed_boundary"]),
                         ("success", n3, n3, ["C2"]))
        self.assertEqual(n3, 72)
        # C2 and C7: the recipient process ends without confirming the boundary of its journal
        for c in ("C2", "C7"):
            self.assertTrue(rows[c]["reasons"] and all(x.startswith("recipient-") for x in rows[c]["reasons"]), c)
            self.assertEqual(rows[c]["pair_outcome_prefix"], "unknown")
        self.assertTrue(all(r["label"] == "предварительно" for r in rows.values()))
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "ev.json"
            r = subprocess.run(PY + [str(STAND / "evaluate_v3.py"), str(self.RUN), "--out", str(out)],
                               capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r.returncode, 0, r.stderr[-2000:])
            self.assertEqual(out.read_bytes(), (self.RUN / "evaluation.json").read_bytes())

    def test_every_boundary_names_the_own_record_of_its_source(self):
        logs = self.copy()
        at = {rows[0]["clock_id"]: {r["seq"]: r for r in rows} for rows in logs.values()}
        co = logs["coordinator.jsonl"]
        sent = {r["block"]: r for r in co if r["event"] == "cut_sent"}
        acks = [r for r in co if r["event"] == "cut_ack"]
        self.assertEqual(len(acks), 3 * 7)
        self.assertFalse([r for r in co if r["event"] in ("cut_unconfirmed", "client_cut_unconfirmed")])
        for r in acks:
            x = at[r["node_clock_id"]][r["cut_seq"]]
            self.assertEqual((x["event"], x["role"], x["block"], x["cut_id"]),
                             ("cut", r["node_role"], r["block"], sent[r["block"]]["cut_id"]))
            self.assertLess(sent[r["block"]]["seq"], r["seq"])
        cuts = [r for r in co if r["event"] == "client_cut"]
        self.assertEqual(len(cuts), 14)
        for r in cuts:
            x = at[r["client_clock_id"]][r["last_seq"]]
            self.assertEqual((x["event"], x["task"]), ("done", r["task"]))
            self.assertEqual(max(at[r["client_clock_id"]]), r["last_seq"])
        (ack,) = [r for r in co if r["event"] == "restart_ack"]          # C7: the planned graceful restart
        self.assertEqual((at[ack["previous_clock_id"]][ack["close_seq"]]["event"], ack["block"]),
                         ("close", self.block_of["C7"]))
        ends = {r["block"]: r["seq"] for r in co if r["event"] == "block_end"}
        for r in acks + cuts + [ack]:
            self.assertLess(r["seq"], ends[r["block"]])

    def test_duplicate_confirmation_in_c3_itself(self):
        first = self.ok_ids("C3")[0]
        res = E.evaluate_journals(self.insert_answer(self.copy(), first, first))
        rows, sc_ = self.rows(res), res["service_confirmation"]
        self.assertEqual((res["integrity"]["accepted"], sc_["ok_requests_confirmed_once"], sc_["ok_requests"]),
                         (False, self.n_ok - 1, self.n_ok))
        self.assertEqual(self.outcome(res, "C3")["pair_outcome"], "unknown")
        self.assertEqual((rows["C3"]["status"], rows["C3"]["pair_outcome_prefix"], rows["C3"]["confirmed_once_in_block"],
                          rows["C3"]["failure_kinds"]), ("confirmed", "unknown", 71, ["service_answer"]))

    def test_duplicate_confirmation_in_c4(self):
        first = self.ok_ids("C4")[0]
        res = E.evaluate_journals(self.insert_answer(self.copy(), first, first))
        rows, sc_ = self.rows(res), res["service_confirmation"]
        self.assertEqual((res["integrity"]["accepted"], sc_["ok_requests_confirmed_once"]), (False, self.n_ok - 1))
        self.assertEqual(self.outcome(res, "C3")["pair_outcome"], "unknown")       # the series stays strict
        self.assertEqual((rows["C3"]["pair_outcome_prefix"], rows["C3"]["confirmed_once_in_block"],
                          rows["C3"]["failure_kinds"]), ("success", 72, []))
        self.assertEqual((rows["C4"]["pair_outcome_prefix"], rows["C4"]["failure_kinds"]), ("unknown", ["service_answer"]))

    def test_c3_identifier_answered_again_in_c4_is_not_drawn_into_c3(self):
        # message 38: matching by request_id in the meter prefix alone would capture this late repeat
        res = E.evaluate_journals(self.insert_answer(self.copy(), self.ok_ids("C4")[0], self.ok_ids("C3")[0]))
        rows, sc_ = self.rows(res), res["service_confirmation"]
        self.assertEqual((res["integrity"]["accepted"], sc_["ok_requests_confirmed_once"],
                          sc_["ok_requests_with_repeated_service_answer"]),
                         (False, self.n_ok - 1, [self.ok_ids("C3")[0]]))
        self.assertEqual(self.outcome(res, "C3")["pair_outcome"], "unknown")
        self.assertEqual((rows["C3"]["pair_outcome_prefix"], rows["C3"]["confirmed_once_in_block"]), ("success", 72))
        self.assertIn("service_answer", rows["C4"]["failure_kinds"])

    def test_registration_between_c3_and_c4_without_a_journal(self):
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        hello = json.loads(json.dumps(next(r for r in co if r["event"] == "role_hello" and r["node_role"] == "service")))
        hello["node_clock_id"] = "service-0000000000cc"
        anchor = next(r for r in co if r["event"] == "block_end" and r["block"] == self.block_of["C3"])
        co.insert(co.index(anchor) + 1, hello)
        Registration35.move_after(co, hello, anchor)
        res = E.evaluate_journals(logs)
        rows, sc_ = self.rows(res), res["service_confirmation"]
        self.assertEqual(sorted(sc_["blocks_with_a_missing_journal_of_a_service_registered_before_start"]),
                         sorted(self.block_of[c] for c in ("C4", "C5", "C6", "C7")))
        self.assertEqual((res["integrity"]["accepted"], self.outcome(res, "C3")["pair_outcome"],
                          self.outcome(res, "C3")["pair_outcome_archive_rule"]), (False, "unknown", "unknown"))
        self.assertEqual((rows["C3"]["status"], rows["C3"]["pair_outcome_prefix"], rows["C3"]["confirmed_once_in_block"]),
                         ("confirmed", "success", 72))
        for c in ("C4", "C5", "C6"):
            self.assertEqual(rows[c]["status"], "boundary_not_confirmed", c)
            self.assertIn("service-0000000000cc: no boundary confirmed for this block", rows[c]["reasons"])

    def test_lost_boundary_confirmation(self):
        clock = self.logs[self.sname][0]["clock_id"]
        b3 = self.block_of["C3"]
        # (a) the coordinator's record of the service boundary of C3 is lost
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        co.remove(next(r for r in co if r["event"] == "cut_ack" and r["block"] == b3 and r["node_clock_id"] == clock))
        for n, r in enumerate(co, 1):
            r["seq"] = n
        res = E.evaluate_journals(logs)
        row = self.rows(res)["C3"]
        self.assertEqual((row["status"], row["pair_outcome_prefix"], row["reason_codes"]),
                         ("boundary_not_confirmed", "unknown", ["no_boundary"]))
        self.assertEqual(row["reasons"], [f"{clock}: no boundary confirmed for this block"])
        self.assertEqual(self.outcome(res, "C3")["pair_outcome"], "success")      # the series does not use boundaries
        # (b) the confirmation names a record that is not the service's own cut of this block: one cause, one code
        logs = self.copy()
        ack = next(r for r in logs["coordinator.jsonl"] if r["event"] == "cut_ack" and r["block"] == b3
                   and r["node_clock_id"] == clock)
        ack["cut_seq"] -= 1
        row = self.rows(E.evaluate_journals(logs))["C3"]
        self.assertEqual((row["status"], row["reason_codes"]), ("boundary_not_confirmed", ["boundary_names_other_record"]))
        self.assertEqual(len(row["reasons"]), 1)
        self.assertIn("names no own record of this block", row["reasons"][0])
        # (c) a client did not report the end of its journal: one cause, one code
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        cut = next(r for r in co if r["event"] == "client_cut" and r["block"] == b3)
        i = co.index(cut)
        co[i] = {k: v for k, v in cut.items() if k not in ("client_clock_id", "last_seq")}
        co[i].update(event="client_cut_unconfirmed", reason="no DONE line")
        row = self.rows(E.evaluate_journals(logs))["C3"]
        self.assertEqual((row["status"], row["reason_codes"]), ("boundary_not_confirmed", ["confirmation_failed"]))
        self.assertEqual(row["reasons"], [f"client of task {cut['task']}: client_cut_unconfirmed (no DONE line)"])

    def test_journals_before_33_have_no_confirmed_boundary(self):
        for run in (self.V32, STAND / "controls_run_v3" / "controls-3500"):
            if not (run / "evaluation.json").is_file():
                continue
            logs, _ = E.load_dir(run)
            res = E.evaluate_journals(logs)
            self.assertTrue(res["prefix"]["blocks"])
            for row in res["prefix"]["blocks"]:
                self.assertEqual((row["status"], row["pair_outcome_prefix"], row["reason_codes"]),
                                 ("boundary_not_confirmed", "unknown", ["format_without_boundaries"]))
                self.assertIn(res["journal_format"], row["reasons"][0])
            self.assertTrue(all(p["prefix_status"] == "boundary_not_confirmed" for p in res["pairs"]))


class Prefix40(_StoredV33):
    """Codex message 40: in a prefix every link whose records are known is checked, also in earlier blocks whose own
    boundary was not confirmed; only a link whose record lies on a clock that has not confirmed a boundary at or after
    that block is left unchecked, and it is listed apart from failures. Copies of controls_run_v33/controls-3500."""

    def c2_recipient(self):
        """The recipient clock that took the opens of C2 and ended without confirming its boundary."""
        co = self.logs["coordinator.jsonl"]
        return next(r["recipient_clock_id"] for r in co if r["event"] == "open_confirmed"
                    and r["block"] == self.block_of["C2"])

    def test_stored_run_lists_only_links_into_the_crashed_recipient(self):
        res = E.evaluate_journals(self.copy())
        rows = self.rows(res)
        r3 = rows["C3"]
        self.assertEqual((r3["status"], r3["pair_outcome_prefix"], r3["confirmed_once_in_block"], r3["integrity_accepted"],
                          r3["failure_kinds"]), ("confirmed", "success", 72, True, []))
        nc = r3["links_not_checked_without_boundary"]
        self.assertTrue(nc)
        self.assertEqual({(x["block"], x["clock_id"]) for x in nc}, {(self.block_of["C2"], self.c2_recipient())})
        self.assertEqual({x["kind"] for x in nc}, {"acknowledgement", "open_confirmation"})
        self.assertEqual(r3["links_not_checked_by_block"], {"C2": len(nc)})
        for c in ("C2", "C7"):
            self.assertEqual(rows[c]["reason_codes"], ["no_boundary"], c)
        for c in ("C1", "C3", "C4", "C5", "C6"):
            self.assertEqual(rows[c]["reason_codes"], [], c)
        self.assertEqual(rows["C1"]["links_not_checked_without_boundary"], [])

    def test_c2_service_repeat_is_visible_in_the_c3_prefix(self):
        # Codex 40: meter and service confirmed their boundaries in C2 itself; only the recipient did not
        first = self.ok_ids("C2")[0]
        res = E.evaluate_journals(self.insert_answer(self.copy(), first, first))
        rows, sc_ = self.rows(res), res["service_confirmation"]
        self.assertEqual((sc_["ok_requests_confirmed_once"], self.outcome(res, "C3")["pair_outcome"]),
                         (self.n_ok - 1, "unknown"))
        self.assertEqual((rows["C2"]["status"], rows["C2"]["pair_outcome_prefix"]), ("boundary_not_confirmed", "unknown"))
        r3 = rows["C3"]
        self.assertEqual((r3["status"], r3["confirmed_once_in_block"], r3["ok_requests_in_block"], r3["integrity_accepted"],
                          r3["failure_kinds"], r3["pair_outcome_prefix"]),
                         ("confirmed", 72, 72, False, ["service_answer"], "unknown"))
        (f,) = r3["failures"]
        self.assertIn(first, f["detail"])
        # the original C3 keeps its success
        self.assertEqual(self.rows(E.evaluate_journals(self.copy()))["C3"]["pair_outcome_prefix"], "success")

    def test_client_answer_to_its_own_send_checked_without_the_recipient_boundary(self):
        logs = self.copy()
        b2 = self.block_of["C2"]
        name = next(k for k in sorted(logs) if k.startswith("client-")
                    and any(r["event"] == "answer" and r["block"] == b2 for r in logs[k]))
        ans = next(r for r in logs[name] if r["event"] == "answer" and r["block"] == b2)
        ans["send_seq"] = ans["seq"]                 # names itself, not its own earlier send
        res = E.evaluate_journals(logs)
        r3 = self.rows(res)["C3"]
        self.assertEqual((r3["integrity_accepted"], r3["failure_kinds"], r3["confirmed_once_in_block"]),
                         (False, ["acknowledgement"], 72))
        self.assertEqual([f["detail"] for f in r3["failures"]], ["client answer does not name its own earlier send"])
        # the acknowledgements naming records of the crashed recipient stay unchecked, not failed
        self.assertTrue(any(x["kind"] == "acknowledgement" for x in r3["links_not_checked_without_boundary"]))

    def test_known_link_of_a_confirmed_earlier_block_still_fails(self):
        logs = self.copy()
        conf = next(r for r in logs["coordinator.jsonl"] if r["event"] == "open_confirmed"
                    and r["block"] == self.block_of["C1"])
        conf["open_mono_ns"] += 1
        r3 = self.rows(E.evaluate_journals(logs))["C3"]
        self.assertEqual((r3["integrity_accepted"], r3["failure_kinds"], r3["pair_outcome_prefix"]),
                         (False, ["open_confirmation"], "unknown"))

    def test_join_refusal_is_kept_apart_from_a_missing_boundary(self):
        # a record of another mode after the C3 boundary of the meter: no join for C4-C6, C1-C3 unaffected
        logs = self.copy()
        b4 = self.block_of["C4"]
        rec = next(r for r in logs[self.mname] if r.get("block") == b4)
        rec["mode"] = "wire56-3300"
        out = E.prefix_outcomes(logs)
        rows = {r["control"]: r for r in out["blocks"]}
        self.assertEqual({c: (r["status"], r["reason_codes"]) for c, r in rows.items()},
                         {"C1": ("confirmed", []), "C2": ("boundary_not_confirmed", ["no_boundary"]),
                          "C3": ("confirmed", []), "C4": ("join_refused", ["join_refused"]),
                          "C5": ("join_refused", ["join_refused"]), "C6": ("join_refused", ["join_refused"]),
                          "C7": ("boundary_not_confirmed", ["no_boundary"])})
        self.assertEqual(rows["C3"]["pair_outcome_prefix"], "success")
        self.assertEqual((rows["C4"]["earlier_blocks_join_refused"], rows["C5"]["earlier_blocks_join_refused"]),
                         ([], ["C4"]))
        self.assertEqual(rows["C5"]["earlier_blocks_without_confirmed_boundary"], ["C2"])
        with self.assertRaises(E.JoinError):        # the recount of the whole archive refuses it
            E.evaluate_journals(self.copy() | {self.mname: logs[self.mname]})

    # --- review of message 40 (adversarial and code review): controls that must stay closed ---

    def client_answer(self, logs, control):
        b = self.block_of[control]
        name = next(k for k in sorted(logs) if k.startswith("client-")
                    and any(r["event"] == "answer" and r["block"] == b and r["ack_seq"] for r in logs[k]))
        return next(r for r in logs[name] if r["event"] == "answer" and r["block"] == b and r["ack_seq"])

    def test_own_link_into_an_unconfirmed_clock_never_passes(self):
        fake = "recipient-0123456789ab"
        for target, seq in ((fake, 13), (self.c2_recipient(), 80)):
            logs = self.copy()
            ans = self.client_answer(logs, "C3")
            ans.update(recipient_clock_id=target, ack_seq=seq)
            res = E.evaluate_journals(logs)
            self.assertFalse(res["integrity"]["accepted"])
            r3 = self.rows(res)["C3"]
            self.assertEqual((r3["status"], r3["pair_outcome_prefix"], r3["reason_codes"]),
                             ("boundary_not_confirmed", "unknown", ["no_boundary"]), target)
            self.assertIn(f"{target}: no boundary confirmed for this block", r3["reasons"])

    def test_earlier_link_into_a_clock_never_met_is_listed_as_such(self):
        logs = self.copy()
        ans = self.client_answer(logs, "C1")
        ans.update(recipient_clock_id="recipient-0123456789ab", ack_seq=13)
        rows = self.rows(E.evaluate_journals(logs))
        self.assertEqual((rows["C1"]["status"], rows["C1"]["reason_codes"]), ("boundary_not_confirmed", ["no_boundary"]))
        r3 = rows["C3"]
        self.assertEqual((r3["pair_outcome_prefix"], r3["links_not_checked_by_block"]), ("success", {"C1": 1, "C2": 15}))
        (x,) = [x for x in r3["links_not_checked_without_boundary"] if x["control"] == "C1"]
        self.assertEqual((x["kind"], x["clock_id"], x["clock_met_by_coordinator"]),
                         ("acknowledgement", "recipient-0123456789ab", False))
        self.assertTrue(all(x["clock_met_by_coordinator"] for x in r3["links_not_checked_without_boundary"]
                            if x["control"] == "C2"))

    def test_coordinator_only_open_checks_of_an_unconfirmed_block(self):
        b2 = self.block_of["C2"]
        for change in ("sha", "status", "remove"):
            logs = self.copy()
            co = logs["coordinator.jsonl"]
            sent = next(r for r in co if r["event"] == "open_sent" and r["block"] == b2)
            conf = next(r for r in co if r["event"] == "open_confirmed" and r["block"] == b2)
            if change == "sha":
                sent["message_sha256"] = "0" * 64
            elif change == "status":
                conf["reply_status"] = 500
            else:
                co.remove(sent)
                for n, r in enumerate(co, 1):
                    r["seq"] = n
            r3 = self.rows(E.evaluate_journals(logs))["C3"]
            self.assertEqual((r3["integrity_accepted"], r3["failure_kinds"], r3["pair_outcome_prefix"]),
                             (False, ["open_confirmation"], "unknown"), change)

    def coverage_copy(self, seq):
        """C2: a coverage confirmation naming the crashed recipient's record at seq (C2 had none)."""
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        unc = next(r for r in co if r["event"] == "coverage_unconfirmed" and r["block"] == self.block_of["C2"])
        i = co.index(unc)
        co[i] = {**{k: v for k, v in unc.items() if k != "reason"}, "event": "coverage_confirmed",
                 "recipient_clock_id": self.c2_recipient(), "covered_seq": seq, "covering_seq": seq - 1,
                 "since_open_mono_ns": 3_000_000_000}
        return logs

    def test_coverage_named_record_known_or_beyond_the_boundary(self):
        r1 = self.c2_recipient()
        cut1 = self.rows(E.evaluate_journals(self.copy()))["C3"]["boundaries"][r1]
        r3 = self.rows(E.evaluate_journals(self.coverage_copy(cut1 - 2)))["C3"]   # a record inside the cut: checked
        self.assertEqual((r3["integrity_accepted"], r3["failure_kinds"]), (False, ["coverage"]))
        r3 = self.rows(E.evaluate_journals(self.coverage_copy(cut1 + 14)))["C3"]  # beyond the cut: listed only
        self.assertEqual((r3["integrity_accepted"], r3["pair_outcome_prefix"]), (True, "success"))
        self.assertIn("coverage", {x["kind"] for x in r3["links_not_checked_without_boundary"]})

    def test_liveness_record_known_or_beyond_the_boundary(self):
        r1 = self.c2_recipient()
        cut1 = self.rows(E.evaluate_journals(self.copy()))["C3"]["boundaries"][r1]
        for seq, accepted in ((cut1 - 2, False), (cut1 + 20, True)):
            logs = self.copy()
            co = logs["coordinator.jsonl"]
            rep = next(r for r in co if r["event"] == "alive_reply" and r["block"] == self.block_of["C2"])
            sent = next(r for r in co if r["event"] == "alive_sent" and r["block"] == self.block_of["C2"])
            rep.update(reply_status=200, recipient_clock_id=r1, probe_id=sent["probe_id"], alive_seq=seq)
            r3 = self.rows(E.evaluate_journals(logs))["C3"]
            self.assertEqual(r3["integrity_accepted"], accepted, seq)
            if not accepted:
                self.assertEqual(r3["failure_kinds"], ["liveness"])
            else:
                self.assertIn("liveness", {x["kind"] for x in r3["links_not_checked_without_boundary"]})

    def test_journal_lost_although_its_boundary_was_confirmed(self):
        logs = self.copy()
        r1 = self.c2_recipient()
        del logs[r1 + ".jsonl"]
        res = E.evaluate_journals(logs)
        self.assertFalse(res["integrity"]["accepted"])
        rows = self.rows(res)
        self.assertEqual(rows["C3"]["journals_confirmed_but_missing"], [r1])
        self.assertEqual((rows["C1"]["status"], rows["C1"]["integrity_accepted"]), ("confirmed", False))
        r3 = rows["C3"]
        # the loss is the one failure (as in the strict recount); the links into the lost journal are listed with it
        self.assertEqual((r3["integrity_accepted"], r3["pair_outcome_prefix"], r3["failure_kinds"]),
                         (False, "unknown", ["confirmed_record_missing"]))
        self.assertEqual(list(r3["links_not_checked_by_block"]), ["C1", "C2"])
        self.assertTrue(all("confirmed boundary record of this clock is missing" in x["detail"]
                            for x in r3["links_not_checked_without_boundary"] if x["control"] == "C1"))

    def test_truncated_between_two_cuts_keeps_the_earlier_cut(self):
        # review Y1/M25: the successor recipient ends between its C4 and C5 cut records
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        r2 = next(r["recipient_clock_id"] for r in co if r["event"] == "open_confirmed" and r["block"] == self.block_of["C3"])
        c4 = next(r["cut_seq"] for r in co if r["event"] == "cut_ack" and r["block"] == self.block_of["C4"]
                  and r["node_clock_id"] == r2)
        c5 = next(r["cut_seq"] for r in co if r["event"] == "cut_ack" and r["block"] == self.block_of["C5"]
                  and r["node_clock_id"] == r2)
        logs[r2 + ".jsonl"] = [r for r in logs[r2 + ".jsonl"] if r["seq"] <= (c4 + c5) // 2]
        res = E.evaluate_journals(logs)
        self.assertIn("confirmed_record_missing", kinds(res))
        r5 = self.rows(res)["C5"]
        self.assertEqual((r5["boundaries"][r2], r5["journals_confirmed_but_truncated"]), (c4, [r2]))
        self.assertEqual(r5["failure_kinds"], ["confirmed_record_missing"])
        self.assertTrue(any(x["clock_id"] == r2 and "missing" in x["detail"]
                            for x in r5["links_not_checked_without_boundary"]))
        self.assertEqual(self.rows(res)["C4"]["pair_outcome_prefix"], self.rows(E.evaluate_journals(self.copy()))["C4"]["pair_outcome_prefix"])

    def test_further_strict_refusals_and_repairs(self):
        # review round 3, reviewer list items 1-3 and 6
        b3, b4 = self.block_of["C3"], self.block_of["C4"]
        logs = self.copy()                       # (1) a cut_ack answering another cut_id
        next(r for r in logs["coordinator.jsonl"] if r["event"] == "cut_ack" and r["block"] == b3)["cut_id"] = "0" * 32
        with self.assertRaisesRegex(E.JoinError, "answers no cut_sent"):
            E.evaluate_journals(logs)
        logs = self.copy()                       # (2) a client_cut written in C3 naming a task of C4
        t4 = next(r["task"] for r in logs["coordinator.jsonl"] if r["event"] == "declare" and r["block"] == b4)
        next(r for r in logs["coordinator.jsonl"] if r["event"] == "client_cut" and r["block"] == b3)["task"] = t4
        with self.assertRaisesRegex(E.JoinError, "names a task of another block"):
            E.evaluate_journals(logs)
        logs = self.copy()                       # (3) a repeated seq 1 in a client journal: no crash, sequence
        name = sorted(k for k in logs if k.startswith("client-"))[0]
        next(r for r in logs[name] if r["event"] == "go")["seq"] = 1
        self.assertEqual(kinds(E.evaluate_journals(logs)), ["sequence"])
        logs = self.copy()                       # (6) a client journal holding only its start record: no claim
        name = sorted(k for k in logs if k.startswith("client-"))[0]
        logs["client-ffffffffffffffffffffffffffffffff.jsonl"] = [dict(logs[name][0], clock_id="client-0000000000ff")]
        self.assertTrue(E.evaluate_journals(logs)["integrity"]["accepted"])

    def test_answer_naming_the_other_client_of_the_block(self):
        # review round 3 item 4: a C3 acknowledgement names the clock of the other C3 client (a confirmed source)
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        cuts = [r for r in co if r["event"] == "client_cut" and r["block"] == self.block_of["C3"]]
        ans = self.client_answer(logs, "C3")
        name = next(k for k in logs if k.startswith("client-") and ans in logs[k])
        other = next(c["client_clock_id"] for c in cuts if c["client_clock_id"] != logs[name][0]["clock_id"])
        ans.update(recipient_clock_id=other, ack_seq=2)
        r3 = self.rows(E.evaluate_journals(logs))["C3"]
        self.assertEqual((r3["status"], r3["integrity_accepted"]), ("confirmed", False))
        self.assertIn("acknowledgement", r3["failure_kinds"])

    def test_relabelled_send_in_a_journal_failing_join(self):
        # review F-06c: a C2 send relabelled to C3; the C2 acknowledgements into the crashed recipient stay listed
        logs = self.copy()
        ans = self.client_answer(logs, "C2")
        name = next(k for k in logs if k.startswith("client-") and ans in logs[k])
        next(r for r in logs[name] if r["seq"] == ans["send_seq"])["block"] = self.block_of["C3"]
        strict = E.evaluate_journals(logs)
        r3 = self.rows(strict)["C3"]
        self.assertEqual(set(r3["failure_kinds"]), {"join", "acknowledgement"})
        n_strict = sum(1 for f in strict["integrity"]["failures"] if f["kind"] == "acknowledgement")
        self.assertEqual(sum(1 for f in r3["failures"] if f["kind"] == "acknowledgement"), n_strict)

    def test_listing_order_follows_the_blocks(self):
        # review M14': links_not_checked_by_block in block order
        logs = self.copy()
        cut = next(r for r in logs["coordinator.jsonl"] if r["event"] == "client_cut" and r["block"] == self.block_of["C1"])
        cut["last_seq"] -= 1
        self.assertEqual(list(self.rows(E.evaluate_journals(logs))["C3"]["links_not_checked_by_block"]), ["C1", "C2"])

    def test_repeated_boundary_confirmation_refused(self):
        # a second confirmation of the same source in its own block, with non-decreasing marks: only the new check
        # can refuse it (an insertion with older marks would be refused for a decreasing perf_ns instead)
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        ack = next(r for r in co if r["event"] == "cut_ack" and r["block"] == self.block_of["C2"])
        co.insert(co.index(ack) + 1, dict(ack))
        for n, r in enumerate(co, 1):
            r["seq"] = n
        with self.assertRaisesRegex(E.JoinError, "repeated node boundary record"):
            E.evaluate_journals(logs)

    def test_boundary_record_outside_its_block_refused(self):
        # Codex message 40 review N-10: a confirmation written in another block would cut a journal by a future record
        co0 = self.logs["coordinator.jsonl"]
        end1 = next(r for r in co0 if r["event"] == "block_end" and r["block"] == self.block_of["C1"])
        for event, control, why in (("restart_ack", "C7", "outside its own block"),
                                    ("client_cut", "C3", "outside its own block")):
            logs = self.copy()
            co = logs["coordinator.jsonl"]
            rec = next(r for r in co if r["event"] == event and r["block"] == self.block_of[control])
            co.remove(rec)
            i = next(n for n, r in enumerate(co) if r["seq"] == end1["seq"])
            co.insert(i, dict(rec, perf_ns=co[i - 1]["perf_ns"], mono_ns=co[i - 1]["mono_ns"],
                              wall_utc_ns=co[i - 1]["wall_utc_ns"]))
            for n, r in enumerate(co, 1):
                r["seq"] = n
            with self.assertRaisesRegex(E.JoinError, why):
                E.evaluate_journals(logs)
        # a restart_ack in its own block but without a planned graceful restart of that clock
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        ack = next(r for r in co if r["event"] == "restart_ack")
        for r in co:
            if r["event"] == "restart_planned" and r["previous_clock_id"] == ack["previous_clock_id"]:
                r["graceful"] = False
        with self.assertRaisesRegex(E.JoinError, "without a planned graceful restart"):
            E.evaluate_journals(logs)

    def test_invalid_earlier_confirmation_makes_no_false_failure(self):
        # review X1: the C1 confirmation of the recipient names one of its heartbeats instead of its cut record
        logs = self.copy()
        r1 = self.c2_recipient()
        ack = next(r for r in logs["coordinator.jsonl"] if r["event"] == "cut_ack" and r["block"] == self.block_of["C1"]
                   and r["node_clock_id"] == r1)
        ack["cut_seq"] = next(r["seq"] for r in logs[r1 + ".jsonl"] if r["event"] == "heartbeat" and r["seq"] < ack["cut_seq"])
        rows = self.rows(E.evaluate_journals(logs))
        self.assertEqual((rows["C1"]["status"], rows["C1"]["reason_codes"]),
                         ("boundary_not_confirmed", ["boundary_names_other_record"]))
        r3 = rows["C3"]
        self.assertEqual((r3["integrity_accepted"], r3["pair_outcome_prefix"]), (True, "success"))
        c1 = [x for x in r3["links_not_checked_without_boundary"] if x["control"] == "C1"]
        self.assertTrue(c1 and all(x["clock_id"] == r1 for x in c1))
        # the recipient journal itself is left out and listed under the latest block that names its clock (C2)
        self.assertIn(("journal_without_known_boundary", r1, "C2"),
                      {(x["kind"], x["clock_id"], x["control"]) for x in r3["links_not_checked_without_boundary"]})

    def test_journal_truncated_before_its_confirmed_record(self):
        # review X7b: the recipient journal ends before the cut record its C1 confirmation names
        logs = self.copy()
        r1 = self.c2_recipient()
        ack = next(r for r in logs["coordinator.jsonl"] if r["event"] == "cut_ack" and r["block"] == self.block_of["C1"]
                   and r["node_clock_id"] == r1)
        logs[r1 + ".jsonl"] = [r for r in logs[r1 + ".jsonl"] if r["seq"] < ack["cut_seq"] - 6]
        res = E.evaluate_journals(logs)
        self.assertIn("confirmed_record_missing", kinds(res))
        r3 = self.rows(res)["C3"]
        self.assertEqual(r3["journals_confirmed_but_truncated"], [r1])
        self.assertEqual((r3["integrity_accepted"], r3["pair_outcome_prefix"]), (False, "unknown"))
        self.assertIn("confirmed_record_missing", r3["failure_kinds"])

    def test_client_journal_missing_or_misnamed(self):
        # review N-02 (journal deleted) and N-12 (the client names another clock in DONE)
        b3 = self.block_of["C3"]
        for case in ("deleted", "misnamed"):
            logs = self.copy()
            cut = next(r for r in logs["coordinator.jsonl"] if r["event"] == "client_cut" and r["block"] == b3)
            if case == "deleted":
                del logs[next(k for k, v in logs.items() if v[0]["clock_id"] == cut["client_clock_id"])]
            else:
                cut["client_clock_id"] = "client-0123456789ab"
            res = E.evaluate_journals(logs)
            self.assertIn("confirmed_record_missing", kinds(res), case)
            r3 = self.rows(res)["C3"]
            self.assertEqual((r3["status"], r3["integrity_accepted"], r3["pair_outcome_prefix"]),
                             ("confirmed", False, "unknown"), case)
            self.assertIn("confirmed_record_missing", r3["failure_kinds"], case)

    def test_client_record_relabelled_to_another_block(self):
        # review N-03: a C3 answer and its send relabelled to C7: the link belongs to the declared task's block
        logs = self.copy()
        ans = self.client_answer(logs, "C3")
        name = next(k for k in logs if k.startswith("client-") and ans in logs[k])
        send = next(r for r in logs[name] if r["seq"] == ans["send_seq"])
        for r in (ans, send):
            r["block"] = self.block_of["C7"]
        ans["ack_seq"] = 99999
        res = E.evaluate_journals(logs)
        self.assertIn("join", kinds(res))
        r3 = self.rows(res)["C3"]
        self.assertFalse(r3["integrity_accepted"])
        self.assertIn("join", r3["failure_kinds"])

    def test_left_out_client_journal_is_listed(self):
        # review X2: the C1 client_cut names its last-but-one record; that journal stays out of later prefixes
        logs = self.copy()
        cut = next(r for r in logs["coordinator.jsonl"] if r["event"] == "client_cut" and r["block"] == self.block_of["C1"])
        cut["last_seq"] -= 1
        rows = self.rows(E.evaluate_journals(logs))
        self.assertEqual((rows["C1"]["status"], rows["C1"]["reason_codes"]),
                         ("boundary_not_confirmed", ["boundary_names_other_record"]))
        r3 = rows["C3"]
        (x,) = [x for x in r3["links_not_checked_without_boundary"] if x["kind"] == "journal_without_known_boundary"]
        self.assertEqual((x["clock_id"], x["control"]), (cut["client_clock_id"], "C1"))

    def test_present_ack_target_on_an_unknown_clock_is_checked(self):
        # review M15/E6: a C2 acknowledgement naming a record of the crashed recipient that lies inside its C1 cut
        r1 = self.c2_recipient()
        cut1 = self.rows(E.evaluate_journals(self.copy()))["C3"]["boundaries"][r1]
        logs = self.copy()
        ans = self.client_answer(logs, "C2")
        ans.update(recipient_clock_id=r1, ack_seq=cut1 - 2)
        r3 = self.rows(E.evaluate_journals(logs))["C3"]
        self.assertEqual((r3["integrity_accepted"], r3["failure_kinds"]), (False, ["acknowledgement"]))

    def test_join_gate_lists_a_record_whose_open_is_unknown(self):
        # review M2: a recipient record of C3 on the successor clock relabelled to a C2 task (opened on the crashed
        # recipient): the open is not known in the prefix, so the link is listed, never a join failure
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        r2 = next(r["recipient_clock_id"] for r in co if r["event"] == "open_confirmed" and r["block"] == self.block_of["C3"])
        k2 = next(r for r in co if r["event"] == "declare" and r["block"] == self.block_of["C2"])
        rec = next(r for r in logs[r2 + ".jsonl"] if r["event"] == "probe" and r.get("block") == self.block_of["C3"])
        rec.update({f: k2[f] for f in ("run_id", "block", "session", "task", "operation")})
        r3 = self.rows(E.evaluate_journals(logs))["C3"]
        self.assertIn(("join", self.c2_recipient(), "C2"), {(x["kind"], x["clock_id"], x["control"])
                                                            for x in r3["links_not_checked_without_boundary"]})
        self.assertNotIn("join", r3["failure_kinds"])

    def test_role_level_reason_names_its_clocks(self):
        # review X3: the recipient of C2 answers no cut request; the crashed recipient is named in the same reason
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        ack = next(r for r in co if r["event"] == "cut_ack" and r["block"] == self.block_of["C2"]
                   and r["node_role"] == "recipient")
        i = co.index(ack)
        co[i] = {**{k: v for k, v in ack.items() if k not in ("node_clock_id", "cut_seq")},
                 "event": "cut_unconfirmed", "reason": "connection:TimeoutError"}
        row = self.rows(E.evaluate_journals(logs))["C2"]
        self.assertEqual(row["reason_codes"], ["confirmation_failed"])
        (text,) = row["reasons"]
        self.assertIn(self.c2_recipient(), text)

    def test_record_moved_in_file_order(self):
        # review N-04: a record of the successor recipient moved to the end of its file
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        r2 = next(r["recipient_clock_id"] for r in co if r["event"] == "open_confirmed" and r["block"] == self.block_of["C3"])
        j = logs[r2 + ".jsonl"]
        j.append(j.pop(20))
        res = E.evaluate_journals(logs)
        self.assertIn("sequence", kinds(res))
        self.assertIn("sequence", self.rows(res)["C3"]["failure_kinds"])

    def test_client_journal_without_any_confirmation_is_listed(self):
        # review F-04: the client_cut of a C2 client is gone, so the coordinator never names that clock
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        cut = next(r for r in co if r["event"] == "client_cut" and r["block"] == self.block_of["C2"])
        co.remove(cut)
        for n, r in enumerate(co, 1):
            r["seq"] = n
        rows = self.rows(E.evaluate_journals(logs))
        self.assertEqual(rows["C2"]["status"], "boundary_not_confirmed")
        r3 = rows["C3"]
        self.assertIn(("journal_without_known_boundary", cut["client_clock_id"], "C2", False),
                      {(x["kind"], x["clock_id"], x["control"], x["clock_met_by_coordinator"])
                       for x in r3["links_not_checked_without_boundary"]})

    def test_prefix_side_checks_of_boundary_records(self):
        # review mutants M17-M19: checks that the strict recount refuses first are kept in prefix_outcomes too
        b7, b3, b4 = self.block_of["C7"], self.block_of["C3"], self.block_of["C4"]
        # (a) the restart_ack of C7 moved into C6: outside its own block
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        ack = next(r for r in co if r["event"] == "restart_ack")
        co.remove(ack)
        end6 = next(r for r in co if r["event"] == "block_end" and r["block"] == self.block_of["C6"])
        co.insert(co.index(end6), dict(ack, perf_ns=end6["perf_ns"], mono_ns=end6["mono_ns"], wall_utc_ns=end6["wall_utc_ns"]))
        for n, r in enumerate(co, 1):
            r["seq"] = n
        row = {r["control"]: r for r in E.prefix_outcomes(logs)["blocks"]}["C7"]
        self.assertIn("confirmation_failed", row["reason_codes"])
        self.assertTrue(any("outside its own block" in x for x in row["reasons"]))
        # (b) the planned restart of that clock is no longer graceful
        logs = self.copy()
        for r in logs["coordinator.jsonl"]:
            if r["event"] == "restart_planned" and r["block"] == b7:
                r["graceful"] = False
        row = {r["control"]: r for r in E.prefix_outcomes(logs)["blocks"]}["C7"]
        self.assertTrue(any("without a planned graceful restart" in x for x in row["reasons"]))
        # (c) a client_cut of C3 names a task of C4
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        t4 = next(r["task"] for r in co if r["event"] == "declare" and r["block"] == b4)
        next(r for r in co if r["event"] == "client_cut" and r["block"] == b3)["task"] = t4
        row = {r["control"]: r for r in E.prefix_outcomes(logs)["blocks"]}["C3"]
        self.assertEqual(row["status"], "boundary_not_confirmed")
        self.assertTrue(any("of another block" in x for x in row["reasons"]))

    def test_service_without_a_c1_boundary_is_not_a_missing_journal(self):
        # review Y4b: the service did not answer the C1 cut request; its journal is in the archive, only not known
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        ack = next(r for r in co if r["event"] == "cut_ack" and r["block"] == self.block_of["C1"]
                   and r["node_role"] == "service")
        i = co.index(ack)
        co[i] = {**{k: v for k, v in ack.items() if k not in ("node_clock_id", "cut_seq")},
                 "event": "cut_unconfirmed", "reason": "connection:TimeoutError"}
        res = E.evaluate_journals(logs)
        self.assertTrue(res["integrity"]["accepted"])
        rows = self.rows(res)
        c1 = rows["C1"]
        self.assertEqual((c1["status"], c1["reason_codes"]), ("boundary_not_confirmed", ["confirmation_failed"]))
        self.assertEqual((c1["known_links"]["integrity_accepted"], c1["known_links"]["failure_kinds"]), (True, []))
        listed = {(x["kind"], x["control"]) for x in c1["known_links"]["links_not_checked_without_boundary"]}
        self.assertIn(("service_journal_missing", "C1"), listed)
        self.assertIn(("journal_without_known_boundary", "C1"), listed)
        self.assertNotIn("None", c1["known_links"]["links_not_checked_by_block"])
        self.assertEqual((rows["C3"]["status"], rows["C3"]["pair_outcome_prefix"]), ("confirmed", "success"))

    def test_unconfirmed_last_block_reports_known_failures(self):
        # review N-05: C7 never gets a boundary, yet a defect of its meter records (known) is reported in its row
        logs = self.copy()
        req = next(r for r in logs[self.mname] if r["event"] == "request" and r["block"] == self.block_of["C7"])
        req["latency_ns"] += 1
        res = E.evaluate_journals(logs)
        row = self.rows(res)["C7"]
        self.assertEqual(row["status"], "boundary_not_confirmed")
        self.assertIn("recomputation", row["known_links"]["failure_kinds"])
        self.assertIn("recomputation", kinds(res))

    def test_lines_without_seq_inside_a_cut_are_seen(self):
        logs = self.copy()
        b2 = self.block_of["C2"]
        name = next(k for k in sorted(logs) if k.startswith("client-") and any(r.get("block") == b2 for r in logs[k]))
        logs[name].insert(2, {"_unparsable_line": 3})
        res = E.evaluate_journals(logs)
        self.assertFalse(res["integrity"]["accepted"])
        r3 = self.rows(res)["C3"]
        self.assertEqual((r3["integrity_accepted"], r3["failure_kinds"]), (False, ["schema", "sequence"]))

    def test_a_later_record_does_not_change_earlier_prefixes(self):
        before = {c: (r["status"], r.get("pair_outcome_prefix")) for c, r in
                  self.rows(E.evaluate_journals(self.copy())).items()}
        for change in ("clock", "duplicate"):
            logs = self.copy()
            meter = logs[self.mname]
            if change == "clock":                    # another clock in a C4 record of the meter
                rec = next(r for r in meter if r.get("block") == self.block_of["C4"])
                rec["clock_id"] = "meter-0123456789ab"
            else:                                    # a copy of the meter's C1 boundary record appended at the end
                c1 = self.rows(E.evaluate_journals(self.copy()))["C1"]["boundaries"][meter[0]["clock_id"]]
                meter.append(dict(next(r for r in meter if r["seq"] == c1), event="close"))
            out = {r["control"]: (r["status"], r.get("pair_outcome_prefix")) for r in E.prefix_outcomes(logs)["blocks"]}
            for c in ("C1", "C2", "C3"):
                self.assertEqual(out[c], before[c], (change, c))

    def test_block_without_its_end_is_not_closed(self):
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        co.remove(next(r for r in co if r["event"] == "block_end" and r["block"] == self.block_of["C7"]))
        for n, r in enumerate(co, 1):
            r["seq"] = n
        row = {r["control"]: r for r in E.prefix_outcomes(logs)["blocks"]}["C7"]
        self.assertEqual((row["status"], row["reason_codes"]), ("block_not_closed", ["block_not_closed"]))


class Prefix46(_StoredV33):
    """Codex message 46: the coordinator's own open records are checked with or without the recipient's boundary.

    In the stored run C2 has no confirmed recipient boundary, so the comparison of each open confirmation with the
    recipient's open record is not checked in the prefix of C3. The coordinator's own checks still apply: open_sent
    and open_confirmed must both exist, and the line sent must equal its declaration, whether or not the
    confirmation exists. Two available records that disagree are a failure, not an unavailable part."""

    def change(self, sent_task, omit=None, wrong_digest=False):
        logs = self.copy()
        co = logs["coordinator.jsonl"]
        if omit is not None:
            co.remove(next(r for r in co if r["event"] == omit and r["task"] == sent_task))
        if wrong_digest:
            next(r for r in co if r["event"] == "open_sent" and r["task"] == sent_task)["message_sha256"] = "a" * 64
        for n, r in enumerate(co, 1):
            r["seq"] = n
        return E.evaluate_journals(logs)

    def c2_opens(self):
        co = self.logs["coordinator.jsonl"]
        tasks = [r["task"] for r in co if r["event"] == "open_sent" and r["block"] == self.block_of["C2"]]
        self.assertEqual(len(tasks), 2)
        return tasks

    def test_original_run_is_unchanged(self):
        res = E.evaluate_journals(self.copy())
        c3 = self.rows(res)["C3"]
        self.assertTrue(res["integrity"]["accepted"])
        self.assertEqual((c3["pair_outcome_prefix"], c3["failure_kinds"]), ("success", []))
        kinds = sorted(r["kind"] for r in c3["links_not_checked_without_boundary"])
        self.assertEqual(kinds, ["acknowledgement"] * 13 + ["open_confirmation"] * 2)

    def test_six_cases_of_check_links_and_the_digest_alone(self):
        details = {(None, True): "open line sent differs from the declared open line",
                   ("open_sent", False): "open_sent missing", ("open_confirmed", False): "open_confirmed missing",
                   ("open_confirmed", True): "open line sent differs from the declared open line; open_confirmed missing"}
        for task in self.c2_opens():
            for (omit, wrong), detail in details.items():
                res = self.change(task, omit, wrong)
                rows = self.rows(res)
                fails = [f for f in res["integrity"]["failures"] if f["kind"] == "open_confirmation"]
                self.assertEqual(sorted({f["kind"] for f in res["integrity"]["failures"]}), ["open_confirmation"])
                self.assertEqual([f["detail"] for f in fails], [detail], (task, omit, wrong))
                self.assertEqual(rows["C2"]["known_links"]["failure_kinds"], ["open_confirmation"], (task, omit, wrong))
                self.assertEqual((rows["C3"]["failure_kinds"], rows["C3"]["pair_outcome_prefix"]),
                                 (["open_confirmation"], "unknown"), (task, omit, wrong))

    def test_unopened_tasks_of_later_blocks_are_not_failures(self):
        rows = self.rows(E.evaluate_journals(self.copy()))
        for c in ("C1", "C3", "C4", "C5", "C6"):
            self.assertNotIn("open_confirmation", rows[c]["failure_kinds"], c)


# ------------------------------------------------------------------ version 3.4 (Codex message 52)

V34 = STAND / "controls_run_v34"
RUN34 = V34 / "controls-3500"
INT34 = V34 / "interrupt-3500"
PRE34 = [RUN_DIR / x for x in ("controls-3500", "sends-3500", "wire56-3300", "tamper/a", "tamper/b", "tamper/c1",
                               "tamper/c2", "tamper/d")] + [STAND / "controls_run_v32" / "controls-3500",
                                                            STAND / "controls_run_v33" / "controls-3500"]
NEW_SECTIONS = ("clock_sources", "block_files", "request_registration", "meter_clock_changes", "torn_tails")


def cs34(boot=None, source="tsc"):
    """A clock_source dictionary as stand_common_v3.clock_source writes it (boot None: files absent)."""
    why = None if boot else "no such file on platform linux"
    return {"boot_id": boot, "boot_id_path": SC.BOOT_ID_PATH, "boot_id_absent": why,
            "clocksource": source if boot else None, "clocksource_path": SC.CLOCKSOURCE_PATH,
            "clocksource_absent": why, "functions": dict(SC.CLOCK_FUNCTIONS)}


def boot(n):
    return f"{n:08x}-0000-4000-8000-{n:012x}"


def add_service34(j, skip=()):
    """The service journal of version 3.4: accept at read and answer after the reply, with the five keys."""
    items, t = [], 1
    for r in j["meter-m.jsonl"]:
        if r["event"] not in ("request", "request_outside_window") or r["request_id"] in skip:
            continue
        keys = {k: r[k] for k in E.KEY}
        items.append((t, "accept", {"request_id": r["request_id"], **keys, "read_perf_ns": t}))
        items.append((t + 1, "answer", {"request_id": r["request_id"], "delay_ms": 0, "held_ns": 1000, **keys,
                                        "accept_seq": 1, "reply_written": True, "replied_perf_ns": t + 1}))
        t += 3
    items.append((t, "close", {}))           # a service that stopped normally: every owed record is written
    js = numbered("service", "service-s", items, {}, mode=j["meter-m.jsonl"][0]["mode"])
    acc = {}
    for r in js:
        if r["event"] == "accept":
            acc[r["request_id"]] = r["seq"]
        elif r["event"] == "answer":
            r["accept_seq"] = acc[r["request_id"]]
    j["service-s.jsonl"] = js
    return js


def build34(boots=None, service_skip=(), **kw):
    """build() turned into stand-v3.4 journals: clock_source in every start record and role_hello, a dispatch record
    per slot before its requests (dispatch_seq), previous_clock_id of the meter, accept/answer of the service. No cut
    round is added (the digests are checked on copies of the stored run)."""
    j = build(**kw)
    boots = boots or {}
    m = j["meter-m.jsonl"]
    bo = next(r for r in m if r["event"] == "block_open")
    w = bo["window_slots"]
    disp = []
    for slot in range(1, w + 2):
        sched = bo["perf_ns"] + (slot - 1) * 100 * MS
        rids = [r["request_id"] for s in E.SIDES for r in m if r["event"] in ("request", "request_outside_window")
                and r["req_seq"] == slot and r["task"] == IDS[s]["task"]]
        disp.append({"event": "dispatch", "role": "meter", "clock_id": "meter-m", "seq": 0, "perf_ns": sched + 1,
                     "mono_ns": sched + 1, "wall_utc_ns": 1_800_000_000_000_000_000 + sched + 1, "mode": m[0]["mode"],
                     "run_id": RUN, "block": BLK, "slot": slot, "scheduled_perf_ns": sched, "request_ids": rids})
    merged = [m[0]]
    rest = m[1:]
    for d in disp:
        while rest and rest[0]["perf_ns"] <= d["perf_ns"]:
            merged.append(rest.pop(0))
        merged.append(d)
    merged += rest
    old_seq = {id(r): r["seq"] for r in m}
    seq_map = {}
    for n, r in enumerate(merged, 1):
        if id(r) in old_seq:
            seq_map[old_seq[id(r)]] = n
        r["seq"] = n
    by_slot = {d["slot"]: d["seq"] for d in disp}
    for r in merged:
        if r["event"] in ("request", "request_outside_window"):
            r["dispatch_seq"] = by_slot[r["req_seq"]]
    merged[0]["previous_clock_id"] = None
    j["meter-m.jsonl"] = merged
    for r in j["coordinator.jsonl"]:
        if r["event"] == "session_check_reply" and r["check_seq"] in seq_map:
            r["check_seq"] = seq_map[r["check_seq"]]
        if r["event"] == "meter_session_end" and r["close_seq"] in seq_map:
            r["close_seq"] = seq_map[r["close_seq"]]
    if "service-s.jsonl" in j:
        add_service34(j, service_skip)
    for name, recs in j.items():
        recs[0]["journal_format"] = "stand-v3.4"
        recs[0]["clock_source"] = cs34(boots.get(recs[0]["clock_id"]))
    for r in j["coordinator.jsonl"]:
        if r["event"] == "role_hello":
            r["clock_source"] = cs34(boots.get(r["node_clock_id"]))
    seal_coordinator(j["coordinator.jsonl"])
    return j


def seal_coordinator(co):
    """Version 3.4: the seal boundary before run_end and its digest in run_end (as Coordinator.seal_and_end)."""
    end = co[-1]
    assert end["event"] == "run_end"
    seal = dict(end, event="seal", perf_ns=end["perf_ns"] - 1, mono_ns=end["mono_ns"] - 1,
                wall_utc_ns=end["wall_utc_ns"] - 1)
    del seal["completed"]
    co.insert(len(co) - 1, seal)
    end["seq"] += 1
    a, b, _, chain = E.chain_points(co)[seal["seq"]]
    end.update(seal_from_bytes=a, seal_to_bytes=b, seal_chain_sha256=chain)


def lines_of(path: Path) -> list[bytes]:
    return path.read_bytes().splitlines(keepends=True)


def rewrite(path: Path, pred, change) -> dict:
    """Change the first record of a journal file matching pred; the line is written in the writer's canonical form."""
    out, hit = [], None
    for line in lines_of(path):
        r = json.loads(line)
        if hit is None and pred(r):
            change(r)
            hit = r
            line = SC.canonical_line(r)
        out.append(line)
    assert hit is not None
    path.write_bytes(b"".join(out))
    return hit


def keep_through(path: Path, pred) -> None:
    """Keep the lines of a journal file up to and including the first record matching pred (a cut at a line end)."""
    out = []
    for line in lines_of(path):
        out.append(line)
        if pred(json.loads(line)):
            path.write_bytes(b"".join(out))
            return
    raise AssertionError(f"no record to cut at in {path.name}")


def pair_of(res, control):
    return next(p for p in res["pairs"] if p["control"] == control)


class Baseline34(unittest.TestCase):
    def test_build34_gives_success_without_findings(self):
        res = ev(build34())
        self.assertEqual((res["version"], res["journal_format"]), ("stand-v3.4", "stand-v3.4"))
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        self.assertEqual(pair(res)["pair_outcome"], "success")
        side = res["request_registration"]["blocks"][0]["sides"]["regular"]
        self.assertEqual((side["received_ok"], side["received_ok_dispatched_accepted_answered"], side["requests"]),
                         (36, 36, []))
        self.assertEqual(pair(res)["block_file_status"], "not_checked")


class Compat34(unittest.TestCase):
    """Every stored evaluation of versions 3.1-3.3 (and the five tamper copies) is reproduced byte for byte by the
    version-3.4 recount; their version string, rules and sections are those of before."""

    def test_all_pre34_evaluations_reproduce_byte_for_byte(self):
        for d in PRE34:
            with self.subTest(d=str(d.relative_to(STAND))):
                self.assertEqual(E.dumps(E.evaluate_dir(d)).encode("utf-8"), (d / "evaluation.json").read_bytes())

    def test_pre34_expectations_reproduce(self):
        for d in (RUN_DIR / "controls-3500", RUN_DIR / "sends-3500", RUN_DIR / "wire56-3300",
                  STAND / "controls_run_v32" / "controls-3500", STAND / "controls_run_v33" / "controls-3500"):
            with self.subTest(d=str(d.relative_to(STAND))):
                ev_ = json.loads((d / "evaluation.json").read_text(encoding="utf-8"))
                scen = json.loads((d / "scenario.json").read_text(encoding="utf-8"))
                stored = json.loads((d / "expectations.json").read_text(encoding="utf-8"))
                self.assertEqual(stored["checks"], json.loads(json.dumps(RC.check_expectations(ev_, scen))))

    def test_old_formats_keep_version_rules_and_sections(self):
        for d in PRE34:
            ev_ = json.loads((d / "evaluation.json").read_text(encoding="utf-8"))
            self.assertEqual(ev_["version"], "stand-v3.3")
            self.assertEqual(set(ev_["rules"]), set(E.RULES))
            for k in NEW_SECTIONS:
                self.assertNotIn(k, ev_, (d, k))
            for p in ev_["pairs"]:
                self.assertNotIn("block_steps", p)
                self.assertNotIn("block_file_status", p)
        self.assertEqual(E.RECOUNT_VERSION["stand-v3.4"], E.VERSION)
        self.assertFalse(set(E.RULES) & set(E.RULES_V34))


class Clock34(unittest.TestCase):
    def test_clock_source_on_this_platform(self):
        cs = SC.clock_source()
        self.assertEqual(set(cs), {"boot_id", "boot_id_path", "boot_id_absent", "clocksource", "clocksource_path",
                                   "clocksource_absent", "functions"})
        self.assertEqual(cs["functions"], {"perf_ns": "time.perf_counter_ns", "mono_ns": "time.monotonic_ns",
                                           "wall_utc_ns": "time.time_ns"})
        if Path(SC.BOOT_ID_PATH).is_file():
            self.assertRegex(cs["boot_id"], E.BOOT_ID_RE)
            self.assertIsNone(cs["boot_id_absent"])
        else:
            self.assertEqual((cs["boot_id"], cs["clocksource"]), (None, None))
            self.assertEqual(cs["boot_id_absent"], f"no such file on platform {sys.platform}")
        self.assertTrue(E._clocksrc_ok(cs))
        with tempfile.TemporaryDirectory() as d:
            b, c = Path(d) / "boot_id", Path(d) / "clocksource"
            b.write_text(boot(7) + "\n", encoding="ascii")
            c.write_text("", encoding="ascii")
            got = SC.clock_source(paths=(("boot_id", str(b)), ("clocksource", str(c))))
            self.assertEqual((got["boot_id"], got["boot_id_absent"], got["clocksource"], got["clocksource_absent"]),
                             (boot(7), None, None, "empty file"))

    def test_start_hello_and_role_hello_carry_equal_clock_source(self):
        logs, _ = E.load_dir(RUN34)
        starts = {recs[0]["clock_id"]: recs[0] for recs in logs.values()}
        self.assertTrue(all(E._clocksrc_ok(s["clock_source"]) for s in starts.values()))
        hellos = [r for r in logs["coordinator.jsonl"] if r["event"] == "role_hello"]
        # the service, the meter and every recipient clock (the first and three successors) answered hello once
        self.assertEqual(len(hellos), 2 + sum(1 for n in logs if n.startswith("recipient-")))
        for r in hellos:
            self.assertEqual(r["clock_source"], starts[r["node_clock_id"]]["clock_source"])
        ev_ = json.loads((RUN34 / "evaluation.json").read_text(encoding="utf-8"))
        ks = ev_["clock_sources"]["kernel_separation"]
        self.assertEqual(ks["status"], "not_shown")
        self.assertIn("placement_local", ks["reason_codes"])
        if sys.platform == "win32" or not Path(SC.BOOT_ID_PATH).is_file():
            self.assertEqual(ev_["clock_sources"]["shared_boot_groups"], [])
            self.assertEqual(len(ev_["clock_sources"]["journals_without_boot_id"]), len(logs))

    def test_hello_mismatch_is_clock_source_failure(self):
        logs, _ = E.load_dir(RUN34)
        h = next(r for r in logs["coordinator.jsonl"] if r["event"] == "role_hello" and r["node_role"] == "meter")
        h["clock_source"] = dict(h["clock_source"], boot_id=boot(9), boot_id_absent=None)
        res = E.evaluate_journals(logs)
        f = [x for x in res["integrity"]["failures"] if x["kind"] == "clock_source"]
        self.assertEqual([x["clock_id"] for x in f], [h["node_clock_id"]])
        self.assertFalse(res["integrity"]["accepted"])
        self.assertEqual(pair_of(res, "C3")["pair_outcome"], "unknown")

    def test_shared_groups_and_kernel_separation(self):
        remote = {"deployment": "remote", "hosts": {"coordinator": "C", "recipient": "I", "meter": "M", "service": "D"}}
        same = {c: boot(1) for c in ("recipient-r", "meter-m", "service-s")}
        out = E.clock_sources(build34(boots=same), remote)
        self.assertEqual([(g["boot_id"], g["roles"]) for g in out["shared_boot_groups"]],
                         [(boot(1), ["meter", "recipient", "service"])])
        self.assertEqual((out["kernel_separation"]["status"], out["kernel_separation"]["reason_codes"]),
                         ("not_shown", ["shared_boot_id"]))
        apart = {"recipient-r": boot(1), "meter-m": boot(2), "service-s": boot(3), "coordinator-c": boot(4)}
        out = E.clock_sources(build34(boots=apart), remote)
        self.assertEqual((out["kernel_separation"]["status"], out["shared_boot_groups"]), ("shown", []))
        out = E.clock_sources(build34(boots={"recipient-r": boot(1), "meter-m": boot(2)}), remote)
        self.assertEqual(out["kernel_separation"]["reason_codes"], ["boot_id_unavailable"])
        self.assertEqual([x["clock_id"] for x in out["journals_without_boot_id"]], ["coordinator-c", "service-s"])
        out = E.clock_sources(build34(boots=apart), {"deployment": "local-loopback", "hosts": {}})
        self.assertEqual(out["kernel_separation"]["reason_codes"], ["placement_local"])
        self.assertIn("не независимость физических генераторов", out["note"])
        # through the recount: a remote run whose nodes share one boot is not shown as separated
        res = ev(build34(boots=same))
        self.assertEqual(res["clock_sources"]["kernel_separation"]["status"], "not_shown")

    def test_malformed_clock_source_is_refused_by_schema(self):
        good = cs34(boot(1))
        for bad in (dict(good, extra=1), dict(good, boot_id_absent="no file"), dict(cs34(), boot_id_absent=None),
                    dict(good, boot_id="not-a-boot-id"), dict(good, functions={}), dict(good, boot_id_path="/x")):
            with self.subTest(bad=bad):
                j = build34()
                j["meter-m.jsonl"][0]["clock_source"] = bad
                with self.assertRaises(E.JoinError):          # a start record refused by the schema
                    ev(j)
                j = build34()
                next(r for r in j["coordinator.jsonl"] if r["event"] == "role_hello")["clock_source"] = bad
                with self.assertRaises(E.JoinError):          # a coordinator record refused by the schema
                    ev(j)


class Digest34(unittest.TestCase):
    def test_journal_boundary_chain_unit(self):
        with tempfile.TemporaryDirectory() as d:
            j = SC.Journal(Path(d) / "x.jsonl", "recipient", MODE)   # its planned-restart close is a boundary
            j.write("delay_set", request_id="a", delay_ms=1)
            j.write("delay_set", request_id="b", delay_ms=2)
            r1, b1 = j.write_boundary("cut", run_id=RUN, block=BLK, cut_id=h("c1"))
            j.write("delay_set", request_id="c", delay_ms=3)
            j.write("delay_set", request_id="d", delay_ms=4)
            r2, b2 = j.write_boundary("cut", run_id=RUN, block=BLK, cut_id=h("c2"))
            rec, b3 = j.finish_boundary(reason="planned restart")
            self.assertEqual(j.finish_boundary(), (None, None))
            data = (Path(d) / "x.jsonl").read_bytes()
        lines = data.splitlines(keepends=True)
        n1, n2 = sum(map(len, lines[:4])), sum(map(len, lines[:7]))
        self.assertEqual((b1["from_bytes"], b1["to_bytes"], b2["from_bytes"], b2["to_bytes"], b3["to_bytes"]),
                         (0, n1, n1, n2, len(data)))
        self.assertEqual(b1["previous_chain_sha256"], SC.ZERO_CHAIN)
        self.assertEqual(b1["chain_sha256"], SC.chain_step(SC.ZERO_CHAIN, data[:n1]))
        self.assertEqual(b2["chain_sha256"], SC.chain_step(b1["chain_sha256"], data[n1:n2]))
        self.assertEqual(b3["chain_sha256"], SC.chain_step(b2["chain_sha256"], data[n2:]))
        self.assertEqual(data, E.canonical_bytes(E.parse_journal_bytes(data)))
        self.assertEqual(E.chain_points(E.parse_journal_bytes(data)),
                         {r1["seq"]: tuple(b1.values()), r2["seq"]: tuple(b2.values()), rec["seq"]: tuple(b3.values())})
        self.assertEqual((rec["event"], rec["reason"]), ("close", "planned restart"))

    def test_every_confirmation_recomputes(self):
        logs, _ = E.load_dir(RUN34)
        clock_of = {recs[0]["clock_id"]: name for name, recs in logs.items()}
        files = {name: (RUN34 / "journals" / name).read_bytes() for name in logs}
        co = logs["coordinator.jsonl"]
        n = Counter()
        prev = {}
        for r in co:
            if r["event"] in ("cut_ack", "client_cut", "restart_ack"):
                clock = r.get("node_clock_id") or r.get("client_clock_id") or r.get("previous_clock_id")
                data = files[clock_of[clock]]
                self.assertEqual(r["previous_chain_sha256"], prev.get(clock, SC.ZERO_CHAIN))
                self.assertEqual(SC.chain_step(r["previous_chain_sha256"], data[r["from_bytes"]:r["to_bytes"]]),
                                 r["chain_sha256"])
                prev[clock] = r["chain_sha256"]
                n[r["event"]] += 1
            elif r["event"] == "block_file":
                n["block_file"] += 1
        self.assertEqual(dict(n), {"cut_ack": 21, "client_cut": 14, "restart_ack": 1, "block_file": 7})
        # the seal: the last coordinator boundary, its digest in run_end (the block_file record of C7 lies before it)
        seal, end = co[-2], co[-1]
        self.assertEqual((seal["event"], end["event"]), ("seal", "run_end"))
        cdata = files["coordinator.jsonl"]
        self.assertEqual(end["seal_to_bytes"], len(cdata) - len(SC.canonical_line(end)))
        last_bf = [r for r in co if r["event"] == "block_file"][-1]
        self.assertEqual(SC.chain_step(last_bf["coordinator_chain_sha256"],
                                       cdata[last_bf["coordinator_to_bytes"]:end["seal_to_bytes"]]),
                         end["seal_chain_sha256"])
        ev_ = json.loads((RUN34 / "evaluation.json").read_text(encoding="utf-8"))
        self.assertFalse([f for f in ev_["integrity"]["failures"] if f["kind"] in ("boundary_digest", "journal_bytes")])

    def service_answer(self, logs, control, last=False):
        (sname,) = [k for k in logs if k.startswith("service-")]
        b = next(r["block"] for r in logs["coordinator.jsonl"] if r["event"] == "declare_block"
                 and r["control"] == control)
        if last:
            return sname, logs[sname][-1]
        return sname, next(r for r in logs[sname] if r["event"] == "answer" and r["run_id"] is not None
                           and r["block"] == b)

    def test_change_before_a_boundary_is_boundary_digest(self):
        logs, _ = E.load_dir(RUN34)
        sname, r = self.service_answer(logs, "C1")
        r["held_ns"] += 1
        res = E.evaluate_journals(logs)
        f = [x for x in res["integrity"]["failures"] if x["kind"] == "boundary_digest"]
        self.assertEqual({x["clock_id"] for x in f}, {logs[sname][0]["clock_id"]})
        self.assertEqual(len(f), 7)                       # the cut of C1 and every later cut of that clock
        self.assertNotEqual(pair_of(res, "C3")["pair_outcome"], "success")
        self.assertFalse(res["integrity"]["accepted"])

    def test_change_after_the_last_boundary_is_not_a_digest_failure(self):
        logs, _ = E.load_dir(RUN34)
        sname, r = self.service_answer(logs, "C7", last=True)
        self.assertEqual(r["event"], "close")
        r["wall_utc_ns"] += 1
        res = E.evaluate_journals(logs)
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        self.assertEqual(pair_of(res, "C3")["pair_outcome"], "success")

    def test_non_canonical_line_is_journal_bytes(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "run"
            shutil.copytree(RUN34, d)
            (p,) = (d / "journals").glob("service-*.jsonl")
            lines = lines_of(p)
            lines[5] = lines[5].replace(b'", "', b'",  "', 1)
            p.write_bytes(b"".join(lines))
            res = E.evaluate_dir(d)
            self.assertEqual(sorted({f["kind"] for f in res["integrity"]["failures"]}), ["journal_bytes"])
            self.assertEqual(pair_of(res, "C3")["pair_outcome"], "unknown")
            logs, _ = E.load_dir(d)
            self.assertTrue(E.evaluate_journals(logs)["integrity"]["accepted"])   # the records themselves are equal

    def test_coordinator_change_is_failure_not_refusal(self):
        logs, _ = E.load_dir(RUN34)
        co = logs["coordinator.jsonl"]
        fi = next(r for r in co if r["event"] == "fault_injected" and r["kind"] == "service_delay")
        fi["delay_ms"] += 1
        res = E.evaluate_journals(logs)
        f = [x for x in res["integrity"]["failures"] if x["kind"] == "boundary_digest"]
        self.assertEqual({x["clock_id"] for x in f}, {co[0]["clock_id"]})
        self.assertEqual(len(f), 8)       # every block_file record from the block of the change on, and run_end (seal)
        self.assertNotIn(co[0]["clock_id"], res["integrity"]["journals_without_integrity"])
        self.assertEqual(pair_of(res, "C3")["pair_outcome"], "unknown")


class BlockFile34(unittest.TestCase):
    def copy(self, t):
        d = Path(t) / "run"
        shutil.copytree(RUN34, d)
        return d

    def test_every_closed_block_has_a_verified_file(self):
        ev_ = json.loads((RUN34 / "evaluation.json").read_text(encoding="utf-8"))
        rows = {x["control"]: x for x in ev_["block_files"]["blocks"]}
        self.assertEqual({c: x["status"] for c, x in rows.items()}, {f"C{i}": "verified" for i in range(1, 8)})
        self.assertTrue(all(x["agrees_with_final_prefix"] and not x["failures"] for x in rows.values()))
        self.assertEqual((rows["C2"]["prefix_status"], rows["C7"]["prefix_status"]),
                         ("boundary_not_confirmed", "boundary_not_confirmed"))
        self.assertEqual(pair_of(ev_, "C3")["pair_outcome_block_file"], "success")
        for i in range(1, 8):
            doc = json.loads((RUN34 / "blocks" / f"block-{i:03d}.json").read_text(encoding="utf-8"))
            self.assertEqual((doc["format"], doc["label"], doc["order"]), ("stand-v3.4-block", "предварительно", i))
            self.assertTrue(all(s["segment_status"] == "stored" for s in doc["sources"]))

    def test_layout_without_paths_or_addresses(self):
        names = sorted(p.name for p in (RUN34 / "blocks").iterdir())
        self.assertEqual([n for n in names if n.endswith(".json")], [f"block-{i:03d}.json" for i in range(1, 8)])
        for d in (RUN34 / "blocks").iterdir():
            if d.is_dir():
                self.assertTrue(all(p.name.endswith(".jsonl.segment") for p in d.iterdir()), d.name)
        paths = re.compile(r"[A-Za-z]:[\\/]|/home/|/Users/|\\\\Users\\\\")
        addrs = re.compile(r"\b\d{1,3}(\.\d{1,3}){3}:\d+|localhost:\d+")
        for p in V34.rglob("*"):
            if p.is_file():
                text = p.read_text(encoding="utf-8")
                self.assertIsNone(paths.search(text), p.name)
                self.assertIsNone(addrs.search(text), p.name)
                self.assertNotIn(b"\r", p.read_bytes(), p.name)

    def test_file_changed_after_recorded(self):
        with tempfile.TemporaryDirectory() as t:
            d = self.copy(t)
            p = d / "blocks" / "block-003.json"
            p.write_bytes(p.read_bytes().replace(b'"label": "', b'"label":  "', 1))
            res = E.evaluate_dir(d)
            rows = {x["control"]: x for x in res["block_files"]["blocks"]}
            self.assertEqual(rows["C3"]["status"], "failed")
            self.assertIn("SHA-256", rows["C3"]["failures"][0])
            self.assertEqual(sorted({f["kind"] for f in res["integrity"]["failures"]}), ["block_file"])
            self.assertEqual((pair_of(res, "C3")["pair_outcome_block_file"], pair_of(res, "C3")["pair_outcome"]),
                             ("unknown", "unknown"))
            self.assertEqual(rows["C4"]["status"], "verified")

    def test_segment_changed(self):
        with tempfile.TemporaryDirectory() as t:
            d = self.copy(t)
            (p,) = (d / "blocks" / "block-003").glob("meter-*.segment")
            p.write_bytes(p.read_bytes().replace(b'"status": "ok"', b'"status": "OK"', 1))
            res = E.evaluate_dir(d)
            row = next(x for x in res["block_files"]["blocks"] if x["control"] == "C3")
            self.assertEqual(row["status"], "failed")
            self.assertTrue(any("chain digest" in f for f in row["failures"]), row["failures"])
            self.assertIn("block_file", {f["kind"] for f in res["integrity"]["failures"]})

    def test_stored_outcome_changed_with_matching_digest(self):
        with tempfile.TemporaryDirectory() as t:
            d = self.copy(t)
            p = d / "blocks" / "block-003.json"
            doc = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(doc["prefix"]["pair_outcome_prefix"], "success")
            doc["prefix"]["pair_outcome_prefix"] = "not_successful"
            data = (json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1) + "\n").encode("utf-8")
            p.write_bytes(data)
            rewrite(d / "journals" / "coordinator.jsonl",
                    lambda r: r["event"] == "block_file" and r["file"] == "blocks/block-003.json",
                    lambda r: r.update(file_sha256=hashlib.sha256(data).hexdigest()))
            res = E.evaluate_dir(d)
            row = next(x for x in res["block_files"]["blocks"] if x["control"] == "C3")
            self.assertEqual(row["status"], "failed")
            self.assertTrue(any("differs from its recount" in f for f in row["failures"]), row["failures"])
            self.assertEqual(sorted({f["kind"] for f in res["integrity"]["failures"]}), ["block_file", "boundary_digest"])
            coordinator = next(c for c, x in res["clocks"].items() if x["role"] == "coordinator")
            self.assertEqual({f["clock_id"] for f in res["integrity"]["failures"] if f["kind"] == "boundary_digest"},
                             {coordinator})
            self.assertEqual(row["pair_outcome_prefix"], "not_successful")
            self.assertEqual(pair_of(res, "C3")["pair_outcome_block_file"], "unknown")

    def test_recorded_file_missing(self):
        with tempfile.TemporaryDirectory() as t:
            d = self.copy(t)
            (d / "blocks" / "block-003.json").unlink()
            res = E.evaluate_dir(d)
            rows = {x["control"]: x["status"] for x in res["block_files"]["blocks"]}
            self.assertEqual(rows["C3"], "missing")
            self.assertEqual({c: s for c, s in rows.items() if c != "C3"}, {c: "verified" for c in rows if c != "C3"})
            self.assertEqual([f["kind"] for f in res["integrity"]["failures"]], ["block_file"])
            # its verified segments are kept for the recount of the later blocks
            self.assertEqual(len(next(x for x in res["block_files"]["blocks"] if x["control"] == "C3")[
                "segments_kept_for_later_blocks"]), 6)

    def test_final_journal_lost_block_file_keeps_its_outcome(self):
        with tempfile.TemporaryDirectory() as t:
            d = self.copy(t)
            (p,) = (d / "journals").glob("meter-*.jsonl")
            p.unlink()
            res = E.evaluate_dir(d)
            self.assertIn("confirmed_record_missing", {f["kind"] for f in res["integrity"]["failures"]})
            self.assertNotIn("block_file", {f["kind"] for f in res["integrity"]["failures"]})
            rows = {x["control"]: x for x in res["block_files"]["blocks"]}
            self.assertEqual({x["status"] for x in rows.values()}, {"final_journal_differs"})
            self.assertEqual(rows["C3"]["final_journals_differing"], [p.name])
            self.assertEqual((pair_of(res, "C3")["pair_outcome_block_file"], pair_of(res, "C3")["pair_outcome"]),
                             ("success", "unknown"))


class Interrupt34(unittest.TestCase):
    """Copies of controls_run_v34/controls-3500 cut as if the coordinator had stopped (Codex message 52, item 5)."""

    def setUp(self):
        logs, _ = E.load_dir(RUN34)
        co = logs["coordinator.jsonl"]
        self.blk = {r["order"]: r["block"] for r in co if r["event"] == "declare_block"}
        self.order = {b: o for o, b in self.blk.items()}
        self.task_order = {r["task"]: self.order[r["block"]] for r in co if r["event"] == "declare"}

    def cut(self, t, points, clients_from):
        """points: role -> predicate of the last record kept; client journals of blocks >= clients_from and the block
        files of blocks >= 4 are removed; recipient journals that serve only blocks after C4 are removed."""
        d = Path(t) / "run"
        shutil.copytree(RUN34, d)
        jd = d / "journals"
        for p in sorted(jd.glob("*.jsonl")):
            recs = [json.loads(x) for x in lines_of(p)]
            role = recs[0]["role"]
            orders = {self.order[r["block"]] for r in recs if r.get("block") in self.order}
            if role == "client":
                if self.task_order[recs[1]["task"]] >= clients_from:
                    p.unlink()
            elif role == "recipient" and 4 not in orders:
                if orders and min(orders) > 4:
                    p.unlink()
            else:
                keep_through(p, points[role]())
        for x in (d / "blocks").iterdir():
            if int(x.name[6:9]) >= 4:
                shutil.rmtree(x) if x.is_dir() else x.unlink()
        return d

    def test_coordinator_stops_inside_c4(self):
        b3, b4 = self.blk[3], self.blk[4]

        def meter():
            seen = {"open": False}

            def m(r):
                seen["open"] = seen["open"] or (r["event"] == "block_open" and r["block"] == b4)
                return seen["open"] and r["event"] == "dispatch"
            return m

        def recipient():
            seen = {"opens": 0}

            def m(r):
                seen["opens"] += r["event"] == "open" and r["block"] == b4
                return seen["opens"] == 2
            return m
        points = {"coordinator": lambda: (lambda r: r["event"] == "clients_go" and r["block"] == b4),
                  "meter": meter, "recipient": recipient,
                  "service": lambda: (lambda r: r["event"] == "cut" and r["block"] == b3)}
        src = json.loads((RUN34 / "evaluation.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as t:
            res = E.evaluate_dir(self.cut(t, points, 4))
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        # C3's block_file record lies after the last coordinator boundary (block_end C3): unanchored, outcome kept
        for c, status in (("C1", "verified"), ("C2", "verified"), ("C3", "unanchored")):
            self.assertEqual((pair_of(res, c)["block_file_status"], pair_of(res, c)["pair_outcome_block_file"]),
                             (status, pair_of(src, c)["pair_outcome_block_file"]), c)
        p4 = pair_of(res, "C4")
        self.assertEqual((p4["prefix_status"], p4["block_file_status"], p4["pair_outcome"]),
                         ("block_not_closed", "block_not_closed", "unknown"))
        self.assertFalse(p4["block_steps"]["closed"])
        for step in ("coverage_confirmed:regular", "session_check_sent", "cut_sent", "block_end", "block_file"):
            self.assertIn(step, p4["block_steps"]["missing"])
        self.assertNotIn("clients_go", p4["block_steps"]["missing"])
        reg = next(x for x in res["request_registration"]["blocks"] if x["control"] == "C4")
        lost = [x for s in E.SIDES for x in reg["sides"][s]["requests"] if x["category"] == "meter_record_unknown"]
        self.assertEqual([x["slot"] for x in lost], [1, 1])
        for c in ("C5", "C6", "C7"):
            self.assertEqual({t_["reason_code"] for t_ in res["tasks"] if t_["control"] == c}, {"no_open"}, c)
            self.assertEqual(pair_of(res, c)["block_file_status"], "block_not_closed", c)

    def test_coordinator_stops_between_block_end_and_block_file(self):
        b4 = self.blk[4]
        cut4 = lambda: (lambda r: r["event"] == "cut" and r["block"] == b4)    # noqa: E731
        points = {"coordinator": lambda: (lambda r: r["event"] == "block_end" and r["block"] == b4),
                  "meter": cut4, "recipient": cut4, "service": cut4}
        with tempfile.TemporaryDirectory() as t:
            res = E.evaluate_dir(self.cut(t, points, 5))
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        row = next(x for x in res["block_files"]["blocks"] if x["control"] == "C4")
        self.assertEqual((row["status"], row["reason_codes"], row["failures"]), ("absent", ["block_file_not_written"], []))
        self.assertEqual((pair_of(res, "C4")["prefix_status"], pair_of(res, "C4")["block_steps"]["missing"]),
                         ("confirmed", ["block_file"]))
        self.assertEqual(pair_of(res, "C3")["pair_outcome_block_file"], "success")

    def test_torn_tail_is_listed_not_refused(self):
        src = json.loads((RUN34 / "evaluation.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "run"
            shutil.copytree(RUN34, d)
            p = d / "journals" / "coordinator.jsonl"
            p.write_bytes(p.read_bytes() + lines_of(p)[3][:40])
            res = E.evaluate_dir(d)
            self.assertEqual(res["torn_tails"], [{"journal": "journals/coordinator.jsonl", "bytes": 40}])
            self.assertTrue(res["integrity"]["accepted"])
            self.assertEqual([p_["pair_outcome"] for p_ in res["pairs"]], [p_["pair_outcome"] for p_ in src["pairs"]])
            self.assertEqual([p_["block_file_status"] for p_ in res["pairs"]], ["verified"] * 7)


class Registration34(unittest.TestCase):
    def test_stored_counts(self):
        ev_ = json.loads((RUN34 / "evaluation.json").read_text(encoding="utf-8"))
        for b in ev_["request_registration"]["blocks"]:
            for side, x in b["sides"].items():
                with self.subTest(control=b["control"], side=side):
                    if (b["control"], side) == ("C4", "additional"):
                        self.assertEqual((x["received_ok"], x["categories"]), (35, {"not_dispatched": 1,
                                                                                    "received_ok": 35}))
                        (r,) = x["requests"]
                        self.assertEqual((r["slot"], r["planned"], r["injected"], r["dispatched"], r["accepted"]),
                                         (10, True, True, False, False))
                    else:
                        self.assertEqual((x["received_ok"], x["categories"], x["requests"]),
                                         (36, {"received_ok": 36}, []))
                    self.assertEqual(x["received_ok_dispatched_accepted_answered"], x["received_ok"])
        t4 = next(t for t in ev_["tasks"] if t["control"] == "C4" and t["side"] == "additional")
        self.assertEqual(list(t4["norm"]["planned"]["missing_reasons"].values()), ["not_dispatched"])
        self.assertEqual(t4["norm"]["planned"]["unknown_reasons"], ["planned_missing"])

    def test_missing_dispatch_entry_is_failure(self):
        j = build34()
        d = find(j, "meter-m.jsonl", lambda r: r["event"] == "dispatch" and r["slot"] == 5)
        d["request_ids"] = d["request_ids"][:1]
        res = ev(j)
        f = [x for x in res["integrity"]["failures"] if x["kind"] == "dispatch"]
        self.assertTrue(f and all(x["clock_id"] == "meter-m" for x in f))
        self.assertEqual(pair(res)["pair_outcome"], "unknown")
        self.assertEqual(pair(res)["planned_norm_block"], "unknown")

    def test_dispatched_without_record_before_block_close_is_failure(self):
        j = build34()
        r = meter_req(j, "additional", 5)
        j["meter-m.jsonl"].remove(r)
        res = ev(j)
        reg = res["request_registration"]["blocks"][0]["sides"]["additional"]
        self.assertEqual([(x["request_id"], x["category"]) for x in reg["requests"]],
                         [(r["request_id"], "meter_record_lost")])
        self.assertIn("dispatch", kinds(res))

    def test_dispatched_without_record_and_without_block_close_is_unknown(self):
        j = build34()
        cut_at = M0 + 1500 * MS + 5000
        j["meter-m.jsonl"] = [r for r in j["meter-m.jsonl"] if r["perf_ns"] <= cut_at]
        kept = {r["request_id"] for r in j["meter-m.jsonl"] if r["event"] == "request"}
        disp = {x for r in j["meter-m.jsonl"] if r["event"] == "dispatch" for x in r["request_ids"]}
        add_service34(j, skip=())
        svc = j["service-s.jsonl"]
        j["service-s.jsonl"] = [r for r in svc if r["seq"] == 1 or r["event"] == "close" or r["request_id"] in kept]
        acc = {}
        for n, r in enumerate(j["service-s.jsonl"], 1):
            r["seq"] = n
            if r["event"] == "accept":
                acc[r["request_id"]] = n
            elif r["event"] == "answer":
                r["accept_seq"] = acc[r["request_id"]]
        j["service-s.jsonl"][0].update(journal_format="stand-v3.4", clock_source=cs34())
        res = ev(j)
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        cats = Counter(x["category"] for s in E.SIDES
                       for x in res["request_registration"]["blocks"][0]["sides"][s]["requests"])
        self.assertEqual(dict(cats), {"meter_record_unknown": 2, "slot_not_reached": 4})
        self.assertEqual(len(disp - kept), 2)
        self.assertEqual(pair(res)["planned_norm_block"], "unknown")

    def test_not_reached_and_reached_no_answer(self):
        for keep_accept, detail in ((False, "not_reached"), (True, "reached_no_answer")):
            with self.subTest(detail=detail):
                j = build34(status={("additional", 5): "timeout"})
                rid = meter_req(j, "additional", 5)["request_id"]
                svc = j["service-s.jsonl"]
                drop = {r["seq"] for r in svc if r.get("request_id") == rid
                        and (r["event"] == "answer" or not keep_accept)}
                j["service-s.jsonl"] = [r for r in svc if r["seq"] not in drop]
                acc = {}
                for n, r in enumerate(j["service-s.jsonl"], 1):
                    r["seq"] = n
                    if r["event"] == "accept":
                        acc[r["request_id"]] = n
                    elif r["event"] == "answer":
                        r["accept_seq"] = acc[r["request_id"]]
                res = ev(j)
                (x,) = res["request_registration"]["blocks"][0]["sides"]["additional"]["requests"]
                self.assertEqual((x["request_id"], x["category"], x["detail"], x["accepted"], x["answered"]),
                                 (rid, "received_failed", detail, keep_accept, False))
                self.assertNotIn("service_accept", kinds(res))

    def svc_change(self, change):
        j = build34()
        rid = meter_req(j, "regular", 7)["request_id"]
        change(j, rid)
        res = ev(j)
        f = [x for x in res["integrity"]["failures"] if x["kind"] == "service_accept"]
        self.assertEqual([x["clock_id"] for x in f], ["meter-m"], res["integrity"]["failures"])
        self.assertEqual(pair(res)["planned_norm_block"], "unknown")
        self.assertEqual(pair(res)["pair_outcome"], "unknown")
        return f

    def test_answer_without_its_accept_is_service_accept(self):
        def change(j, rid):
            a = find(j, "service-s.jsonl", lambda r: r["event"] == "answer" and r["request_id"] == rid)
            a["accept_seq"] = a["seq"] - 2            # the answer record of the previous request
        self.assertIn("names no earlier accept", self.svc_change(change)[0]["detail"])

    def test_accept_keys_differ_from_declaration_is_service_accept(self):
        def change(j, rid):
            for r in j["service-s.jsonl"]:
                if r.get("request_id") == rid:
                    r["task"] = IDS["additional"]["task"]
        self.assertIn("keys differ", self.svc_change(change)[0]["detail"])

    def test_answer_marks_out_of_order_is_service_accept(self):
        def change(j, rid):
            a = find(j, "service-s.jsonl", lambda r: r["event"] == "answer" and r["request_id"] == rid)
            a["replied_perf_ns"] = a["perf_ns"] + 1
        self.assertIn("marks out of order", self.svc_change(change)[0]["detail"])

    def test_two_accepts_of_one_request_are_service_accept(self):
        def change(j, rid):
            svc = j["service-s.jsonl"]
            acc = find(j, "service-s.jsonl", lambda r: r["event"] == "accept" and r["request_id"] == rid)
            svc.append(dict(acc, seq=len(svc) + 1, perf_ns=svc[-1]["perf_ns"] + 1, mono_ns=svc[-1]["mono_ns"] + 1))
        self.assertIn("2 accept records", self.svc_change(change)[0]["detail"])

    def test_meter_clock_changed_makes_held_unknown(self):
        j = build34(lat={("additional", 17): 150 * MS})
        res0 = ev(j)
        self.assertEqual((pair(res0)["planned_norm_regular"], pair(res0)["planned_norm_additional"]),
                         ("held", "violated"))
        find(j, "coordinator.jsonl", lambda r: r["event"] == "session_check_reply")["meter_clock_id"] = "meter-x"
        res = ev(j)
        p = pair(res)
        self.assertEqual((p["planned_norm_regular"], p["planned_norm_additional"], p["background_norm_regular"]),
                         ("unknown", "violated", "unknown"))
        self.assertIn("meter_clock_changed", task(res, "regular")["norm"]["planned"]["unknown_reasons"])
        self.assertEqual(task(res, "additional")["norm"]["planned"]["unknown_reasons"], [])
        self.assertEqual(res["meter_clock_changes"], [{"block": BLK, "control": "C9", "clocks": ["meter-m", "meter-x"]}])


class Service34(unittest.TestCase):
    def setUp(self):
        if not can_bind():
            self.skipTest("cannot bind 127.0.0.1 here; live runs not executed")

    def node(self, d, role="service", env=None):
        p, addr = start_node(role, d, MODE, env)
        self.addCleanup(end, p)
        return p, SC.parse_addr(addr)

    def test_accept_then_answer_after_reply(self):
        with tempfile.TemporaryDirectory() as d:
            p, a = self.node(d)
            rids = [h("x1"), h("x2")]
            self.assertEqual(SC.call(a, {"type": "delay", "request_id": rids[1], "delay_ms": 150})["status"], "ok")
            for rid in rids:
                self.assertEqual(SC.call(a, {"type": "bg", "request_id": rid, **IDS["regular"]})["status"], "ok")
            cut = SC.call(a, {"type": "cut", "run_id": RUN, "block": BLK, "cut_id": h("cut")})
            self.assertEqual(cut["status"], "cut")
            SC.call(a, {"type": "stop"})
            p.wait(timeout=15)
            (jp,) = Path(d).glob("service-*.jsonl")
            recs = [json.loads(x) for x in jp.read_text(encoding="utf-8").splitlines()]
        self.assertIsNone(next((E.schema_problem(r, E.SCHEMA_V34) for r in recs if E.schema_problem(r, E.SCHEMA_V34)),
                               None))
        at = {r["seq"]: r for r in recs}
        answers = [r for r in recs if r["event"] == "answer"]
        self.assertEqual([r["request_id"] for r in answers], rids)
        for r in answers:
            a_ = at[r["accept_seq"]]
            self.assertEqual((a_["event"], a_["request_id"]), ("accept", r["request_id"]))
            self.assertEqual({k: a_[k] for k in E.KEY}, IDS["regular"])
            self.assertEqual({k: r[k] for k in E.KEY}, IDS["regular"])
            self.assertLess(a_["seq"], r["seq"])
            self.assertLessEqual(a_["read_perf_ns"], r["replied_perf_ns"])
            self.assertLessEqual(r["replied_perf_ns"], r["perf_ns"])
            self.assertTrue(r["reply_written"])
            self.assertLess(r["seq"], cut["cut_seq"])
        self.assertGreaterEqual(answers[1]["held_ns"], 150 * MS)

    def test_cut_reply_carries_chain(self):
        with tempfile.TemporaryDirectory() as d:
            p, a = self.node(d)
            replies = []
            for n in range(2):
                SC.call(a, {"type": "bg", "request_id": h(f"r{n}"), **IDS["additional"]})
                replies.append(SC.call(a, {"type": "cut", "run_id": RUN, "block": BLK, "cut_id": h(f"c{n}")}))
            (jp,) = Path(d).glob("service-*.jsonl")
            data = jp.read_bytes()
            SC.call(a, {"type": "stop"})
            p.wait(timeout=15)
        prev, start = SC.ZERO_CHAIN, 0
        for r in replies:
            self.assertEqual((r["previous_chain_sha256"], r["from_bytes"]), (prev, start))
            self.assertEqual(SC.chain_step(prev, data[start:r["to_bytes"]]), r["chain_sha256"])
            prev, start = r["chain_sha256"], r["to_bytes"]

    def test_segment_message(self):
        with tempfile.TemporaryDirectory() as d:
            p, a = self.node(d)
            cut = SC.call(a, {"type": "cut", "run_id": RUN, "block": BLK, "cut_id": h("c")})
            clock = cut["clock_id"]
            seg = SC.call(a, {"type": "segment", "clock_id": clock, "from_bytes": 0, "to_bytes": cut["to_bytes"]})
            (jp,) = Path(d).glob("service-*.jsonl")
            self.assertEqual(seg["text"].encode("utf-8"), jp.read_bytes()[:cut["to_bytes"]])
            self.assertEqual(SC.chain_step(SC.ZERO_CHAIN, seg["text"].encode("utf-8")), cut["chain_sha256"])
            other = "meter" + clock[len("service"):]
            for msg, status in (({"clock_id": other, "from_bytes": 0, "to_bytes": 10}, "error"),
                                ({"clock_id": clock, "from_bytes": 10, "to_bytes": 10}, "error"),
                                ({"clock_id": clock, "from_bytes": -1, "to_bytes": 10}, "error"),
                                ({"clock_id": "service-000000000000", "from_bytes": 0, "to_bytes": 10}, 404),
                                ({"clock_id": clock, "from_bytes": 0, "to_bytes": 10 ** 9}, 416)):
                with self.subTest(msg=msg):
                    self.assertEqual(SC.call(a, {"type": "segment", **msg})["status"], status)
            SC.call(a, {"type": "stop"})
            p.wait(timeout=15)

    def test_meter_successor_needs_predecessor_journal(self):
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run(PY + [str(STAND / "node_v3.py"), "--role", "meter", "--mode", MODE, "--journal-dir", d,
                                     "--service", "127.0.0.1:9", "--successor-of", "meter-000000000000"],
                               capture_output=True, text=True, encoding="utf-8", timeout=30)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("--successor-of", r.stderr)
            self.assertEqual(os.listdir(d), [])
            r = subprocess.run(PY + [str(STAND / "node_v3.py"), "--role", "meter", "--mode", MODE, "--check"],
                               capture_output=True, text=True, encoding="utf-8", timeout=30)
            self.assertEqual(json.loads(r.stdout)["clock_source"]["functions"], SC.CLOCK_FUNCTIONS)


class ProcessesV34(unittest.TestCase):
    def setUp(self):
        if not can_bind():
            self.skipTest("cannot bind 127.0.0.1 here; live runs not executed")

    def test_runner_refuses_interrupt_faults_where_they_do_not_belong(self):
        scen = json.loads((STAND / "scenario_interrupt_v3.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as d:
            cases = {"remote": None, "stop_not_last": [scen["blocks"][3], scen["blocks"][0]],
                     "two_faults": [dict(scen["blocks"][1], coordinator_stop={"after_go_ms": 1200})]}
            for name, blocks in cases.items():
                with self.subTest(case=name):
                    f = Path(d) / f"{name}.json"
                    f.write_text(json.dumps(dict(scen, blocks=blocks or scen["blocks"])), encoding="utf-8")
                    args = [str(Path(d) / f"out-{name}"), "--mode", MODE, "--scenario", str(f)]
                    if name == "remote":
                        args += ["--remote", "--placement", "coordinator=A,recipient=B,meter=C,service=D"]
                    with redirect_stderr(io.StringIO()):
                        self.assertEqual(RC.main(args), 2)
                    self.assertFalse((Path(d) / f"out-{name}").exists())

    def test_live_interrupt_run(self):
        made, ports = [], []
        real_popen, real_start = subprocess.Popen, RC._start_node

        class Recorded(real_popen):
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                made.append(self)

        def start(*a, **k):
            p, addr = real_start(*a, **k)
            ports.append(addr)
            return p, addr
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            with mock.patch.object(subprocess, "Popen", Recorded), mock.patch.object(RC, "_start_node", start), \
                    redirect_stdout(io.StringIO()):
                code = RC.main([str(out), "--mode", MODE, "--scenario", str(STAND / "scenario_interrupt_v3.json")])
            self.assertEqual(code, 0)
            self.assertTrue(json.loads((out / "expectations.json").read_text(encoding="utf-8"))["all_reproduced"])
            ev_ = json.loads((out / "evaluation.json").read_text(encoding="utf-8"))
            self.assertEqual({p["control"]: (p["regular"], p["additional"], p["planned_norm_block"],
                                             p["background_norm_block"], p["overlap"]["state"], p["pair_outcome"],
                                             p["prefix_status"], p["block_file_status"]) for p in ev_["pairs"]},
                             {"K1": ("delivered", "not_delivered", "held", "held", "confirmed", "success",
                                     "confirmed", "verified"),
                              "K2": ("delivered", "not_delivered", "unknown", "unknown", "gap", "unknown",
                                     "boundary_not_confirmed", "verified"),
                              "K3": ("delivered", "not_delivered", "held", "held", "confirmed", "success",
                                     "confirmed", "unanchored"),
                              "K4": ("delivered", "not_delivered", "held", "held", "gap", "unknown",
                                     "block_not_closed", "block_not_closed")})
            self.assertEqual([len(p["outside_window_records"]) for p in ev_["pairs"]], [2, 0, 2, 2])
            self.assertEqual(len(ev_["meter_clock_changes"]), 1)
            text = (out / "journals" / "coordinator.jsonl").read_text(encoding="utf-8")
            self.assertNotIn('"run_end"', text)
            self.assertNotIn('"seal"', text)
        self.assertTrue(made and ports)
        self.assertEqual([p.args for p in made if p.poll() is None], [])
        for addr in ports:                 # nobody listens on a port of the run any more
            with self.assertRaises(OSError):
                socket.create_connection(addr, timeout=1.0).close()


class StoredV34(unittest.TestCase):
    def setUp(self):
        if not (RUN34 / "evaluation.json").is_file():
            self.skipTest("stand/controls_run_v34 is not present")

    def test_reevaluation_equals_stored_bytes(self):
        for d in (RUN34, INT34):
            with self.subTest(d=d.name), tempfile.TemporaryDirectory() as t:
                self.assertEqual(E.dumps(E.evaluate_dir(d)).encode("utf-8"), (d / "evaluation.json").read_bytes())
                out = Path(t) / "ev.json"
                r = subprocess.run(PY + [str(STAND / "evaluate_v3.py"), str(d), "--out", str(out)],
                                   capture_output=True, text=True, encoding="utf-8")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(out.read_bytes(), (d / "evaluation.json").read_bytes())

    def test_expectations_reproduced(self):
        for d, n in ((RUN34, 7), (INT34, 4)):
            ev_ = json.loads((d / "evaluation.json").read_text(encoding="utf-8"))
            scen = json.loads((d / "scenario.json").read_text(encoding="utf-8"))
            checks = RC.check_expectations(ev_, scen)
            self.assertTrue(checks and all(c["ok"] for c in checks), [c for c in checks if not c["ok"]])
            stored = json.loads((d / "expectations.json").read_text(encoding="utf-8"))
            self.assertEqual(stored["checks"], json.loads(json.dumps(checks)))
            self.assertEqual(len(ev_["pairs"]), n)
            self.assertEqual((ev_["version"], ev_["journal_format"], ev_["integrity"]["accepted"]),
                             ("stand-v3.4", "stand-v3.4", True))

    def test_scenario_copies_equal_inputs(self):
        self.assertEqual((RUN34 / "scenario.json").read_bytes(), (STAND / "scenario_controls_v3.json").read_bytes())
        self.assertEqual((INT34 / "scenario.json").read_bytes(), (STAND / "scenario_interrupt_v3.json").read_bytes())

    def test_tamper_v34_reproduced(self):
        rep = json.loads((V34 / "tamper" / "tamper_results.json").read_text(encoding="utf-8"))
        self.assertTrue(rep["all_checks_hold"])
        for name, v in rep["variants"].items():
            self.assertTrue(any(c["check"].startswith("boundary_digest on every changed clock") and c["ok"]
                                for c in v["checks"]), name)
            self.assertTrue(any(f["kind"] == "boundary_digest" for f in v["integrity_failures"]), name)
            d = V34 / "tamper" / name
            self.assertEqual(E.dumps(E.evaluate_dir(d)).encode("utf-8"), (d / "evaluation.json").read_bytes(), name)
        with tempfile.TemporaryDirectory() as t:
            out = Path(t) / "tamper"
            with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                self.assertEqual(TV.main([str(RUN34), str(out)]), 0)
            again = json.loads((out / "tamper_results.json").read_text(encoding="utf-8"))
            for name in rep["variants"]:
                self.assertEqual(again["variants"][name]["checks"], rep["variants"][name]["checks"], name)
                for p in (V34 / "tamper" / name / "journals").glob("*.jsonl"):
                    self.assertEqual(p.read_bytes(), (out / name / "journals" / p.name).read_bytes())

    def test_dispatch_cost_reproduced(self):
        with tempfile.TemporaryDirectory() as t:
            out = Path(t) / "cost.json"
            r = subprocess.run(PY + [str(STAND / "dispatch_cost_v34.py"),
                                     str(STAND / "controls_run_v33" / "controls-3500"), str(RUN34), "--out", str(out)],
                               capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(out.read_bytes(), (V34 / "dispatch_cost.json").read_bytes())
        doc = json.loads((V34 / "dispatch_cost.json").read_text(encoding="utf-8"))
        self.assertIn("не опыт", doc["evidence_kind"])
        self.assertEqual(doc["v34"]["dispatch_lag_ns"]["n"], 7 * 35 - 2)    # window slots without injected delays

    def test_nodes_never_saw_side_or_control(self):
        files = [p for d in (RUN34, INT34) for p in (d / "journals").glob("*.jsonl")
                 if p.name.split("-")[0] in ("recipient", "meter", "service", "client")]
        files += [p for d in (RUN34, INT34) for p in (d / "blocks").rglob("*.segment")
                  if p.name.split("-")[0] in ("recipient", "meter", "service", "client")]
        self.assertTrue(files)
        for p in files:
            text = p.read_text(encoding="utf-8")
            for word in ("regular", "additional", '"side"', '"control"', '"order"', '"open_order"'):
                self.assertNotIn(word, text, p.name)
            for c in ("C1", "C2", "C3", "C4", "C5", "C6", "C7", "K1", "K2", "K3", "K4"):
                self.assertNotIn(f'"{c}"', text, p.name)


# ------------------------------------------------------------------ version 3.4: review fixes (fixer F)

def copy34(t, src=None):
    d = Path(t) / "run"
    shutil.copytree(src or RUN34, d, ignore=shutil.ignore_patterns("evaluation.json", "expectations.json"))
    return d


def doc34(d, order):
    p = d / "blocks" / f"block-{order:03d}.json"
    return p, json.loads(p.read_text(encoding="utf-8"))


def write_doc34(d, order, doc, record=True):
    """Write a block file in the coordinator's form; record=True also puts its SHA-256 into the block_file record
    (the coordinator journal changes, so its later digests no longer recount)."""
    p = d / "blocks" / f"block-{order:03d}.json"
    data = (json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1) + "\n").encode("utf-8")
    p.write_bytes(data)
    if record:
        rewrite(d / "journals" / "coordinator.jsonl",
                lambda r: r["event"] == "block_file" and r["file"] == f"blocks/block-{order:03d}.json",
                lambda r: r.update(file_sha256=hashlib.sha256(data).hexdigest()))


def freeze34(logs, wall, files, keep_files=False):
    """The whole stand stopped at one wall moment (one computer): every journal cut at it, the block files kept only
    if the cut coordinator journal records them; recounted in memory with the canonical bytes."""
    cut = {n: [r for r in recs if r["wall_utc_ns"] <= wall] for n, recs in logs.items()}
    cut = {n: recs for n, recs in cut.items() if recs}
    co = cut["coordinator.jsonl"]
    orders = {r["block"]: r["order"] for r in co if r["event"] == "declare_block"}
    allowed = {f"blocks/block-{orders[r['block']]:03d}" for r in co if r["event"] == "block_file"}
    blocks = {p: x for p, x in files.items() if keep_files or p[:16] in allowed}
    raw = {n: E.canonical_bytes(r) for n, r in cut.items()}
    return E.evaluate_journals(json.loads(json.dumps(cut)), archive={"raw": raw, "blocks": blocks, "tails": {}})


def rows34(res):
    return {x["control"]: x for x in res["block_files"]["blocks"]}


def details(res, kind=None):
    return [f["detail"] for f in res["integrity"]["failures"] if kind is None or f["kind"] == kind]


class Anchor34(unittest.TestCase):
    """Review finding 1: the block_file record of the last block lies in the segment of the coordinator's seal."""

    def test_edit_of_the_last_block_file_with_its_record_is_found(self):
        with tempfile.TemporaryDirectory() as t:
            d = copy34(t)
            _, doc = doc34(d, 7)
            doc["clock_sources"]["kernel_separation"] = {"status": "shown", "reason_codes": [], "reasons": []}
            doc["keys"]["cut_id"] = "f" * 32
            write_doc34(d, 7, doc)
            res = E.evaluate_dir(d)
        self.assertFalse(res["integrity"]["accepted"])
        self.assertTrue(any("run_end" in x for x in details(res, "boundary_digest")), details(res))
        row = rows34(res)["C7"]
        self.assertEqual(row["status"], "failed")
        self.assertIn("keys differ from the declaration and the cut round of the block", row["failures"])
        self.assertIn("clock_sources differ from their recount from the stored segments", row["failures"])

    def test_every_stored_block_file_is_anchored(self):
        ev_ = json.loads((RUN34 / "evaluation.json").read_text(encoding="utf-8"))
        self.assertEqual({x["control"]: (x["status"], x["anchored"]) for x in ev_["block_files"]["blocks"]},
                         {f"C{i}": ("verified", True) for i in range(1, 8)})
        ev_ = json.loads((INT34 / "evaluation.json").read_text(encoding="utf-8"))
        self.assertEqual({x["control"]: (x["status"], x["anchored"]) for x in ev_["block_files"]["blocks"]},
                         {"K1": ("verified", True), "K2": ("verified", True), "K3": ("unanchored", False),
                          "K4": ("block_not_closed", None)})
        self.assertEqual(pair_of(ev_, "K3")["pair_outcome_block_file"], "success")

    def test_seal_and_run_end_structure(self):
        logs, _ = E.load_dir(RUN34)
        co = logs["coordinator.jsonl"]
        bad = copy.deepcopy(logs)
        bc = bad["coordinator.jsonl"]
        bad["coordinator.jsonl"] = bc[:-2] + [bc[-1]]          # run_end without its seal
        bc[-1]["seq"] -= 1
        with self.assertRaises(E.JoinError):
            E.evaluate_journals(bad)
        changed = copy.deepcopy(logs)
        changed["coordinator.jsonl"][-1]["seal_chain_sha256"] = "0" * 64
        res = E.evaluate_journals(changed)
        self.assertEqual([f["event_id"] for f in res["integrity"]["failures"]], [_eid34(co[-1])])
        self.assertEqual(res["integrity"]["failures"][0]["kind"], "boundary_digest")
        self.assertNotIn(co[0]["clock_id"], res["integrity"]["journals_without_integrity"])


def _eid34(r):
    return f"{r['clock_id']}:{r['seq']}"


class Segments34(unittest.TestCase):
    """Review findings 2 and 15: the recount of a block file reads only the segments its documents name and
    verify; every field of a document that can be recounted is."""

    def test_unreferenced_segment_file_is_a_failure(self):
        with tempfile.TemporaryDirectory() as t:
            d = copy34(t)
            (seg,) = (d / "blocks" / "block-003").glob("meter-*.segment")
            (d / "blocks" / "block-003" / "meter-0000000000ff.jsonl.segment").write_bytes(seg.read_bytes())
            res = E.evaluate_dir(d)
        row = rows34(res)["C3"]
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["failures"], ["unreferenced file blocks/block-003/meter-0000000000ff.jsonl.segment"])
        self.assertEqual(kinds(res), ["block_file"])

    def test_segment_path_elsewhere_is_a_failure(self):
        with tempfile.TemporaryDirectory() as t:
            d = copy34(t)
            _, doc = doc34(d, 3)
            src = next(s for s in doc["sources"] if s["role"] == "service")
            keep = d / "blocks" / "block-003" / "keep"
            keep.mkdir()
            (keep / "svc.bin").write_bytes((d / src["segment"]).read_bytes())
            src["segment"] = "blocks/block-003/keep/svc.bin"
            write_doc34(d, 3, doc)
            res = E.evaluate_dir(d)
        row = rows34(res)["C3"]
        self.assertTrue(any("segment is not stored at blocks/block-003/" in f for f in row["failures"]), row)
        self.assertIn(f"unreferenced file blocks/block-003/{src['journal']}.segment", row["failures"])

    def test_unrecorded_block_file_reports_no_outcome(self):
        """The stand stops between block_end of K3 and its block_file record (every journal cut at that wall moment);
        the file of K3 is on disk but no record fixes its SHA-256."""
        logs, _ = E.load_dir(INT34)
        src = json.loads((INT34 / "evaluation.json").read_text(encoding="utf-8"))
        k3 = pair_of(src, "K3")["block"]
        wall = next(r for r in logs["coordinator.jsonl"] if r["event"] == "block_end" and r["block"] == k3)["wall_utc_ns"]
        res = freeze34(logs, wall, E.read_blocks(INT34), keep_files=True)
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        row = rows34(res)["K3"]
        self.assertEqual((row["status"], row["pair_outcome_prefix"], row["failures"]), ("unrecorded", "success", []))
        self.assertEqual(pair_of(res, "K3")["pair_outcome_block_file"], "unknown")
        self.assertEqual(pair_of(res, "K1")["pair_outcome_block_file"], "success")

    def test_source_with_another_chain_than_its_confirmation(self):
        with tempfile.TemporaryDirectory() as t:
            d = copy34(t)
            _, doc = doc34(d, 3)
            src = next(s for s in doc["sources"] if s["role"] == "meter")
            seg = (d / src["segment"]).read_bytes() + b"{}\n"       # a segment and digest consistent with each other
            (d / src["segment"]).write_bytes(seg)
            src["to_bytes"] += 3
            src["chain_sha256"] = SC.chain_step(src["previous_chain_sha256"], seg)
            write_doc34(d, 3, doc)
            res = E.evaluate_dir(d)
        self.assertIn(f"meter {src['clock_id']}: differs from the confirmation record it names", rows34(res)["C3"]["failures"])

    def test_coordinator_entry_with_another_digest_than_its_record(self):
        with tempfile.TemporaryDirectory() as t:
            d = copy34(t)
            _, doc = doc34(d, 3)
            doc["coordinator"]["chain_sha256"] = "1" * 64
            write_doc34(d, 3, doc)
            res = E.evaluate_dir(d)
        self.assertIn("coordinator: digest differs from the block_file record", rows34(res)["C3"]["failures"])

    def test_segment_that_skips_the_previous_stored_segment(self):
        """C2's meter segment marked as not stored: C3's meter segment chains to its own confirmation, but does not
        continue the last stored segment of the meter journal (C1's)."""
        with tempfile.TemporaryDirectory() as t:
            d = copy34(t)
            _, doc = doc34(d, 2)
            src = next(s for s in doc["sources"] if s["role"] == "meter")
            (d / src["segment"]).unlink()
            src.update(segment=None, segment_status="fetch_failed")
            write_doc34(d, 2, doc, record=False)
            res = E.evaluate_dir(d)
        self.assertTrue(any("does not continue the previous stored segment of its journal" in f
                            for f in rows34(res)["C3"]["failures"]), rows34(res)["C3"]["failures"])

    def test_sources_must_match_the_confirmations_one_to_one(self):
        with tempfile.TemporaryDirectory() as t:
            d = copy34(t)
            _, doc = doc34(d, 3)
            gone = next(s for s in doc["sources"] if s["role"] == "client")
            doc["sources"].remove(gone)
            (d / gone["segment"]).unlink()
            write_doc34(d, 3, doc)
            res = E.evaluate_dir(d)
        self.assertIn("sources do not match the confirmations of the block one to one", rows34(res)["C3"]["failures"])

    def test_dispatch_after_its_request_thread_is_dispatch(self):
        j = build34()
        r = meter_req(j, "regular", 5)
        r["thread_perf_ns"] = r["scheduled_perf_ns"]      # before its dispatch record (scheduled + 1), not before schedule
        res = ev(j)
        self.assertEqual(kinds(res), ["dispatch"])
        self.assertTrue(any("dispatch_seq" in x for x in details(res, "dispatch")))

    def test_confirmation_naming_a_record_that_is_no_boundary(self):
        logs, _ = E.load_dir(RUN34)
        co = logs["coordinator.jsonl"]
        ack = next(r for r in co if r["event"] == "cut_ack" and r["node_role"] == "service")
        ack["cut_seq"] -= 1
        res = E.evaluate_journals(logs)
        self.assertTrue(any(f"names {ack['node_clock_id']}:{ack['cut_seq']}, which is not a boundary record" in x
                            for x in details(res, "boundary_digest")), details(res))


class Bridge34(unittest.TestCase):
    """Review finding 6: an earlier boundary written but not stored is bridged, never ends segment storage."""

    def fake(self, path, fail_first=False):
        calls = {"n": 0}

        def fetch(role, name, clock, a, b):
            calls["n"] += 1
            if fail_first and calls["n"] == 1:
                raise ValueError("malformed reply")
            data = Path(path).read_bytes()[a:b]
            if len(data) != b - a:
                raise OSError("short")
            return data
        return type("Fake", (), {"assembled": {}, "chain_of": {}, "fetch": staticmethod(fetch),
                                 "_write_new": staticmethod(RC.Coordinator._write_new)})()

    def test_store_bridges_an_unacknowledged_boundary(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "meter-aaaaaaaaaaaa.jsonl"
            j = SC.Journal(p, "meter", MODE, clock_id="meter-aaaaaaaaaaaa")
            j.write("session_check", run_id=RUN, block=BLK, in_window=True)
            _, b1 = j.write_boundary("cut", run_id=RUN, block=BLK, cut_id=h("1"))
            j.write("session_check", run_id=RUN, block=BLK, in_window=True)
            _, b2 = j.write_boundary("cut", run_id=RUN, block=BLK, cut_id=h("2"))     # its reply is lost
            j.write("session_check", run_id=RUN, block=BLK, in_window=True)
            _, b3 = j.write_boundary("cut", run_id=RUN, block=BLK, cut_id=h("3"))
            _, b4 = j.write_boundary("cut", run_id=RUN, block=BLK, cut_id=h("4"))      # lost as well
            _, b5 = j.write_boundary("cut", run_id=RUN, block=BLK, cut_id=h("5"))
            j.finish()
            data = p.read_bytes()
            bdir = Path(d) / "block"
            bdir.mkdir()
            co = self.fake(p, fail_first=True)
            self.assertEqual(RC.Coordinator.store(co, bdir, p.name, "meter", "meter-aaaaaaaaaaaa", b1),
                             ("fetch_failed", None, None))                 # a malformed reply is a status
            self.assertEqual(RC.Coordinator.store(co, bdir, p.name, "meter", "meter-aaaaaaaaaaaa", b1)[0], "stored")
            bdir = Path(d) / "block1"
            bdir.mkdir()
            status, seg, bridge = RC.Coordinator.store(co, bdir, p.name, "meter", "meter-aaaaaaaaaaaa", b3)
            self.assertEqual((status, bridge["from_bytes"], bridge["to_bytes"]), ("stored", b1["to_bytes"],
                                                                                  b3["from_bytes"]))
            self.assertEqual((bridge["previous_chain_sha256"], bridge["chain_sha256"]),
                             (b1["chain_sha256"], b2["chain_sha256"]))
            self.assertEqual((bdir / f"{p.name}.bridge.segment").read_bytes(), data[b1["to_bytes"]:b3["from_bytes"]])
            bdir2 = Path(d) / "block2"
            bdir2.mkdir()
            status, _, bridge = RC.Coordinator.store(co, bdir2, p.name, "meter", "meter-aaaaaaaaaaaa", b5)
            self.assertEqual((status, bridge["chain_sha256"]), ("stored", b4["chain_sha256"]))
            self.assertEqual(co.assembled[p.name], data[:b5["to_bytes"]])
            # a confirmation whose previous chain the bytes in between do not give is not contiguous
            bad = dict(b5, previous_chain_sha256="0" * 64)
            co2 = self.fake(p)
            co2.assembled, co2.chain_of = {p.name: data[:b1["to_bytes"]]}, {p.name: b1["chain_sha256"]}
            bdir3 = Path(d) / "block3"
            bdir3.mkdir()
            self.assertEqual(RC.Coordinator.store(co2, bdir3, p.name, "meter", "meter-aaaaaaaaaaaa", bad)[0],
                             "not_contiguous")
            self.assertEqual(list(bdir3.iterdir()), [])
        self.assertEqual(E.chain_over(b1["chain_sha256"], data[b1["to_bytes"]:b1["to_bytes"] + 5], "meter"), None)

    def test_live_run_with_a_lost_segment_reply(self):
        if not can_bind():
            self.skipTest("cannot bind 127.0.0.1 here; live runs not executed")
        real = RC.Coordinator.fetch
        state = {"failed": 0}

        def fetch(self_, role, name, clock, a, b):
            if role == "meter" and a == 0 and not state["failed"]:
                state["failed"] = 1
                raise OSError("reply lost")
            return real(self_, role, name, clock, a, b)
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            with mock.patch.object(RC.Coordinator, "fetch", fetch), redirect_stdout(io.StringIO()):
                RC.main([str(out), "--mode", MODE, "--only", "C3,C5"])
            res = json.loads((out / "evaluation.json").read_text(encoding="utf-8"))
            names = sorted(p.name for p in (out / "blocks" / "block-005").iterdir())
        self.assertTrue(state["failed"])
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        rows = rows34(res)
        self.assertEqual([x["segment_status"] for x in rows["C3"]["sources_not_stored"]], ["fetch_failed"])
        self.assertEqual(rows["C3"]["status"], "verified")
        self.assertEqual((rows["C5"]["status"], len(rows["C5"]["bridged"])), ("verified", 1))
        self.assertTrue(rows["C5"]["bridged"][0].startswith("meter-"))
        self.assertIn(rows["C5"]["bridged"][0] + ".bridge.segment", names)


class Freeze34(unittest.TestCase):
    """Review finding 3: the whole stand stops at any coordinator record of C4 (every journal cut at that wall moment,
    one computer, one wall clock): never a failure; earlier blocks keep their outcomes."""

    def test_freeze_at_every_coordinator_record_of_c4(self):
        logs, _ = E.load_dir(RUN34)
        files = E.read_blocks(RUN34)
        src = json.loads((RUN34 / "evaluation.json").read_text(encoding="utf-8"))
        co = logs["coordinator.jsonl"]
        b4 = pair_of(src, "C4")["block"]
        b5 = pair_of(src, "C5")["block"]
        i0 = next(i for i, r in enumerate(co) if r["event"] == "block_start" and r["block"] == b4)
        i1 = next(i for i, r in enumerate(co) if r["event"] == "block_start" and r["block"] == b5)
        seen = Counter()
        for k in range(i0, i1):
            res = freeze34(logs, co[k]["wall_utc_ns"], files)
            with self.subTest(point=k - i0, event=co[k]["event"]):
                self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
                for c in ("C1", "C2", "C3"):
                    self.assertEqual((pair_of(res, c)["pair_outcome"], pair_of(res, c)["pair_outcome_block_file"]),
                                     (pair_of(src, c)["pair_outcome"], pair_of(src, c)["pair_outcome_block_file"]), c)
                self.assertEqual(pair_of(res, "C4")["pair_outcome"], "unknown")
            seen[co[k]["event"]] += 1
        self.assertGreaterEqual(seen["open_sent"], 2)
        self.assertEqual(seen["block_file"], 1)

    def test_coordinator_cut_after_open_sent_with_the_other_journals_whole(self):
        with tempfile.TemporaryDirectory() as t:
            d = copy34(t, INT34)
            src = json.loads((INT34 / "evaluation.json").read_text(encoding="utf-8"))
            k4 = pair_of(src, "K4")["block"]
            n = {"open_sent": 0}

            def second_open(r):
                n["open_sent"] += r["event"] == "open_sent" and r["block"] == k4
                return n["open_sent"] == 2
            keep_through(d / "journals" / "coordinator.jsonl", second_open)
            res = E.evaluate_dir(d)
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        for c in ("K1", "K3"):
            self.assertEqual(pair_of(res, c)["pair_outcome"], pair_of(src, c)["pair_outcome"])
        self.assertTrue(any(x.startswith("open_confirmed:") for x in pair_of(res, "K4")["block_steps"]["missing"]))
        self.assertNotIn("open_confirmation", kinds(res))

    def test_service_journal_ending_without_close_leaves_answers_unknown(self):
        full, _ = E.load_dir(RUN34)
        src = json.loads((RUN34 / "evaluation.json").read_text(encoding="utf-8"))
        (sname,) = [n for n in full if n.startswith("service-")]
        b3, b4 = pair_of(src, "C3")["block"], pair_of(src, "C4")["block"]
        co = full["coordinator.jsonl"]
        # the stand stops at session_check_sent of C4; the service journal lost the answers its writer still owed
        # (it ends at its first answer of C4), while the meter recorded those replies as 'ok'
        wall = next(r for r in co if r["event"] == "session_check_sent" and r["block"] == b4)["wall_utc_ns"]
        logs = {n: [r for r in recs if r["wall_utc_ns"] <= wall] for n, recs in full.items()}
        logs = {n: recs for n, recs in logs.items() if recs}
        svc = logs[sname]
        first4 = next(i for i, r in enumerate(svc) if r["event"] == "answer" and r["block"] == b4)
        logs[sname] = svc[:first4 + 1]
        res = E.evaluate_journals(logs)
        self.assertNotIn("service_answer", kinds(res))
        self.assertIn(b4, res["service_confirmation"]["blocks_with_answers_not_known"])
        reg = next(x for x in res["request_registration"]["blocks"] if x["block"] == b4)
        self.assertFalse(reg["accept_journals_known"])
        self.assertEqual(pair_of(res, "C3")["pair_outcome"], pair_of(src, "C3")["pair_outcome"])
        self.assertNotIn(b3, res["service_confirmation"]["blocks_with_answers_not_known"])


class Registration34Fix(unittest.TestCase):
    """Review findings 4, 7 and 10."""

    def test_truncated_service_journal_is_not_known(self):
        logs, _ = E.load_dir(RUN34)
        src = json.loads((RUN34 / "evaluation.json").read_text(encoding="utf-8"))
        (sname,) = [n for n in logs if n.startswith("service-")]
        b3 = pair_of(src, "C3")["block"]
        i = next(i for i, r in enumerate(logs[sname]) if r["event"] == "cut" and r["block"] == b3)
        logs[sname] = logs[sname][:i + 1]
        res = E.evaluate_journals(logs)
        self.assertIn("confirmed_record_missing", kinds(res))
        self.assertNotIn("service_answer", kinds(res))
        reg = {x["control"]: x for x in res["request_registration"]["blocks"]}
        self.assertTrue(reg["C3"]["accept_journals_known"])
        self.assertFalse(reg["C4"]["accept_journals_known"])
        side = reg["C4"]["sides"]["regular"]
        self.assertEqual((side["accepted"], side["answered"], side["received_ok"]), (0, 0, 36))
        self.assertEqual(side["requests"], [])                     # received ok: no row; accepted/answered unknown
        res2 = ev(build34(status={("additional", 5): "timeout"}))
        j = build34(status={("additional", 5): "timeout"})
        j["service-s.jsonl"] = [r for r in j["service-s.jsonl"] if r["event"] != "close"]
        rid = meter_req(j, "additional", 5)["request_id"]
        j["service-s.jsonl"] = [r for r in j["service-s.jsonl"] if r.get("request_id") != rid]
        renumber_service(j)
        (x,) = ev(j)["request_registration"]["blocks"][0]["sides"]["additional"]["requests"]
        self.assertEqual((x["accepted"], x["answered"], x["detail"]), (None, None, None))
        (x,) = res2["request_registration"]["blocks"][0]["sides"]["additional"]["requests"]
        self.assertEqual((x["accepted"], x["answered"]), (True, True))

    def test_accept_of_an_unknown_request_id_is_service_accept_on_the_service(self):
        for slot in ("000", "017", "999"):
            with self.subTest(slot=slot):
                j = build34()
                svc = j["service-s.jsonl"]
                acc = find(j, "service-s.jsonl", lambda r: r["event"] == "accept")
                svc.insert(len(svc) - 1, dict(acc, request_id=f"{IDS['regular']['task']}:{slot}",
                                              perf_ns=svc[-1]["perf_ns"], mono_ns=svc[-1]["mono_ns"]))
                renumber_service(j)
                res = ev(j)
                f = [x for x in res["integrity"]["failures"] if x["kind"] == "service_accept"]
                self.assertEqual([(x["clock_id"], "unknown request_id" in x["detail"]) for x in f],
                                 [("service-s", True)])
                self.assertNotIn("dispatch", kinds(res))

    def test_two_answers_of_one_accept_are_service_accept(self):
        j = build34(status={("additional", 5): "timeout"})        # caught whatever the meter recorded
        rid = meter_req(j, "additional", 5)["request_id"]
        svc = j["service-s.jsonl"]
        a = find(j, "service-s.jsonl", lambda r: r["event"] == "answer" and r["request_id"] == rid)
        svc.insert(len(svc) - 1, dict(a, perf_ns=svc[-1]["perf_ns"], mono_ns=svc[-1]["mono_ns"]))
        renumber_service(j, keep_accept_seq=True)
        res = ev(j)
        self.assertTrue(any("2 answer records name the accept" in x for x in details(res, "service_accept")),
                        details(res))

    def test_reply_not_written_for_a_received_reply_is_service_accept(self):
        j = build34()
        rid = meter_req(j, "regular", 7)["request_id"]
        find(j, "service-s.jsonl", lambda r: r["event"] == "answer" and r["request_id"] == rid)["reply_written"] = False
        res = ev(j)
        self.assertTrue(any("says the reply was not written" in x for x in details(res, "service_accept")))
        self.assertEqual(pair(res)["pair_outcome"], "unknown")


def renumber_service(j, keep_accept_seq=False):
    acc = {}
    for n, r in enumerate(j["service-s.jsonl"], 1):
        old, r["seq"] = r["seq"], n
        if r["event"] == "accept":
            acc[old] = n
            acc.setdefault(("rid", r["request_id"]), n)
        elif r["event"] == "answer":
            r["accept_seq"] = acc.get(r["accept_seq"], r["accept_seq"]) if keep_accept_seq else acc[("rid", r["request_id"])]


class ClockFix34(unittest.TestCase):
    """Review findings 5 and 9."""
    REMOTE = {"deployment": "remote", "hosts": {"coordinator": "C", "recipient": "I", "meter": "M", "service": "D"}}

    def test_separation_needs_every_node_journal(self):
        apart = {"recipient-r": boot(1), "meter-m": boot(2), "service-s": boot(3), "coordinator-c": boot(4)}
        j = build34(boots=apart)
        out = E.clock_sources({"coordinator.jsonl": j["coordinator.jsonl"]}, self.REMOTE)
        self.assertEqual((out["kernel_separation"]["status"], out["kernel_separation"]["reason_codes"]),
                         ("not_shown", ["journal_missing"]))
        del j["service-s.jsonl"]
        out = E.clock_sources(j, self.REMOTE)
        self.assertEqual(out["kernel_separation"]["reason_codes"], ["journal_missing"])
        self.assertIn("role service", out["kernel_separation"]["reasons"][0])

    def test_one_boot_is_one_group_whatever_clocksource(self):
        j = build34(boots={"recipient-r": boot(1), "meter-m": boot(1), "service-s": boot(2)})
        j["meter-m.jsonl"][0]["clock_source"]["clocksource"] = "hpet"
        out = E.clock_sources(j, self.REMOTE)
        (g,) = out["shared_boot_groups"]
        self.assertEqual((g["boot_id"], g["clocks"], g["clocksources_differ"]),
                         (boot(1), ["meter-m", "recipient-r"], True))
        self.assertEqual(out["kernel_separation"]["reason_codes"], ["shared_boot_id"])


class TornTail34(unittest.TestCase):
    """Review finding 8."""

    def svc(self, d):
        (p,) = (d / "journals").glob("service-*.jsonl")
        return p

    def test_whole_record_without_its_lf_is_a_failure(self):
        with tempfile.TemporaryDirectory() as t:
            d = copy34(t)
            p = self.svc(d)
            p.write_bytes(p.read_bytes()[:-1])
            res = E.evaluate_dir(d)
        self.assertTrue(any("a complete record without its LF" in x for x in details(res, "journal_bytes")))

    def test_bytes_after_close_are_a_failure(self):
        with tempfile.TemporaryDirectory() as t:
            d = copy34(t)
            p = self.svc(d)
            p.write_bytes(p.read_bytes() + b'{"event": "acc')
            res = E.evaluate_dir(d)
        self.assertTrue(any("bytes after the close record" in x for x in details(res, "journal_bytes")))

    def test_journal_without_any_lf_is_listed_not_joined(self):
        with tempfile.TemporaryDirectory() as t:
            d = copy34(t)
            (d / "journals" / "meter-0000000000aa.jsonl").write_bytes(b'{"clock_id": "meter-0000000000aa", "ev')
            res = E.evaluate_dir(d)
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        self.assertIn({"journal": "journals/meter-0000000000aa.jsonl", "bytes": 38, "not_joined": True},
                      res["torn_tails"])

    def test_non_utf8_journal_is_refused_not_a_traceback(self):
        with tempfile.TemporaryDirectory() as t:
            d = copy34(t)
            p = self.svc(d)
            data = p.read_bytes()
            p.write_bytes(data[:200] + b"\xff" + data[201:])
            with self.assertRaises(E.JoinError):
                E.evaluate_dir(d)


class JournalSeq34(unittest.TestCase):
    """Review finding 11."""

    def test_unencodable_field_leaves_no_seq_gap(self):
        with tempfile.TemporaryDirectory() as d:
            j = SC.Journal(Path(d) / "service-aaaaaaaaaaaa.jsonl", "service", MODE)
            with self.assertRaises(UnicodeEncodeError):
                j.write("delay_set", request_id="\ud800", delay_ms=1)
            self.assertEqual(j.write("delay_set", request_id="a", delay_ms=1)["seq"], 2)
            j.finish()
            seqs = [json.loads(x)["seq"] for x in (Path(d) / "service-aaaaaaaaaaaa.jsonl").read_text(
                encoding="utf-8").splitlines()]
        self.assertEqual(seqs, [1, 2, 3])


class ReplyOrder34(unittest.TestCase):
    """Review finding 12: 'the reply is sent, then the answer is recorded' is checked, not only claimed."""

    def setUp(self):
        if not can_bind():
            self.skipTest("cannot bind 127.0.0.1 here; live runs not executed")

    def test_after_runs_once_the_reply_is_readable(self):
        import select
        import threading
        seen, box = {}, {}
        done = threading.Event()

        def after(written, perf_ns):
            r, _, _ = select.select([box["client"]], [], [], 1.0)
            seen["readable"] = bool(r) and b"after-reply" in box["client"].recv(4096, socket.MSG_PEEK)
            seen["written"] = written
            done.set()

        def handle(msg, raw, server):
            return SC.AfterReply({"status": "ok", "tag": "after-reply"}, after)
        with redirect_stdout(io.StringIO()):
            server = SC.serve(("127.0.0.1", 0), handle)
        th = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()
        try:
            with socket.create_connection(server.server_address, timeout=5) as c:
                box["client"] = c
                c.sendall(b'{"type": "x"}\n')
                self.assertTrue(done.wait(5))
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(seen, {"readable": True, "written": True})

    def test_reply_to_a_closed_client_is_recorded_as_not_written(self):
        import struct
        import time
        with tempfile.TemporaryDirectory() as d:
            p, addr = start_node("service", d, MODE)
            self.addCleanup(end, p)
            a = SC.parse_addr(addr)
            rid = h("closed")
            SC.call(a, {"type": "delay", "request_id": rid, "delay_ms": 2000})
            c = socket.create_connection(a, timeout=5)
            c.sendall((json.dumps({"type": "bg", "request_id": rid, **IDS["regular"]}) + "\n").encode("utf-8"))
            # reset only once the service has read the line (its accept record is written): a reset before the read
            # would discard the line itself on some platforms
            (jp,) = Path(d).glob("service-*.jsonl")
            end_at = time.monotonic() + 1.5
            while f'"request_id": "{rid}"' not in jp.read_text(encoding="utf-8") and time.monotonic() < end_at:
                time.sleep(0.01)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            c.close()                                  # reset: the reply cannot be written
            end_at = time.monotonic() + 5.0
            while '"event": "answer"' not in jp.read_text(encoding="utf-8") and time.monotonic() < end_at:
                time.sleep(0.02)
            # a request_id that cannot be written as received (a lone surrogate) is recorded as a replacement
            with socket.create_connection(a, timeout=5) as c2:
                c2.sendall(b'{"type": "bg", "request_id": "\\ud800"}\n')
                c2.makefile("rb").readline()
            cut = SC.call(a, {"type": "cut", "run_id": RUN, "block": BLK, "cut_id": h("cut")})
            self.assertEqual(cut["status"], "cut")
            SC.call(a, {"type": "stop"})
            p.wait(timeout=15)
            (jp,) = Path(d).glob("service-*.jsonl")
            recs = [json.loads(x) for x in jp.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([r["seq"] for r in recs], list(range(1, len(recs) + 1)))
        self.assertIsNone(next((E.schema_problem(r, E.SCHEMA_V34) for r in recs if E.schema_problem(r, E.SCHEMA_V34)),
                               None))
        (ans,) = [r for r in recs if r["event"] == "answer" and r["request_id"] == rid]
        self.assertFalse(ans["reply_written"])
        self.assertGreaterEqual(ans["held_ns"], 2000 * MS)
        bad = [r for r in recs if r["event"] == "accept" and r["request_id"].startswith("invalid:")]
        self.assertEqual([r["request_id"] for r in bad], ['invalid:"\\ud800"'])


if __name__ == "__main__":
    unittest.main()
