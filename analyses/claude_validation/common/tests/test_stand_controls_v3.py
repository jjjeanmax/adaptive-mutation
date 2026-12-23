"""stand/ version 3: wire format (Codex's wire56), rules of evaluate_v3.py on invented journals,
the stored run controls_run_v3 (controls-3500, wire56-3300, negative controls on copies) and live
runs.

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_stand_controls_v3 -v

Classes Wire, Baseline, Schema, Recompute, Binding, OpenConfirmation, Window, Readiness, Gap, Modes,
Deliver, Negative and Pair build messages or journals in memory (no processes, no network).  Class
StoredV3 re-evaluates stand/controls_run_v3 and compares with the stored files.  Class
ProcessesV3 starts the programs as separate processes on 127.0.0.1 only; it is skipped with a
message when 127.0.0.1 cannot be bound, and a skip is not a pass.
Evidence kind: проверка программ на 127.0.0.1 (не опыт).
"""
import copy
import hashlib
import io
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import unittest
import uuid
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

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


def numbered(role, clock, items, start_fields, u_perf=100, u_mono=100, mode=MODE):
    """items: (reading, event, fields); sorted by reading (stable), numbered after a start record;
    perf_ns = mono_ns = reading."""
    items = sorted(items, key=lambda x: x[0])
    t0 = (items[0][0] if items else 1) - 1
    base = {"clocks": clocks(u_perf, u_mono), "python": "3.12.3", "implementation": "cpython", "platform": "linux",
            "machine": "x86_64", "journal_format": SC.FORMAT}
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
          coverage_record=True, mode=MODE):
    """One block, journals of coordinator, recipient and meter as dict name -> records."""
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
                               "latency_uncertainty_ns": u_m, "message_sha256": SC.sha256_text(block_line(window_ms))})]
    for s in E.SIDES:
        for slot in range(1, w + 2):
            if (s, slot) in drop_req:
                continue
            order = SC.PLANNED_SLOTS.index(slot) + 1 if slot in SC.PLANNED_SLOTS else None
            rid = RQ[s][order - 1] if order else AD.unplanned_key(IDS[s]["task"], slot)
            sent = M0 + (slot - 1) * 100 * MS + 10_000 + sent_shift.get((s, slot), 0)
            ev = "request"
            if slot == w + 1:
                ev, sent = "request_outside_window", M0 + window_ms * MS + tail_shift
            la = lat.get((s, slot), 1 * MS)
            st = status.get((s, slot), "ok")
            cls = classify(la, u_m, st)
            met.append((sent + la, ev, {"request_id": rid, "planned": order is not None, "planned_order": order,
                                        **IDS[s], "req_seq": slot, "sent_perf_ns": sent, "answered_perf_ns": sent + la,
                                        "latency_ns": la, "latency_uncertainty_ns": u_m, "status": st, "class": cls,
                                        "violation": {"exceeded": True, "within": False, "indeterminate": None}[cls]}))
    met.append((M0 + session_at, "session_check", {"run_id": RUN, "block": BLK,
                                                    "in_window": 0 <= session_at < window_ms * MS}))
    met.append((M0 + window_ms * MS + 400 * MS, "block_close", {"run_id": RUN, "block": BLK,
                                                               "scheduled": {IDS[s]["task"]: w for s in E.SIDES},
                                                               "outside_scheduled": {IDS[s]["task"]: 1 for s in E.SIDES}}))
    mj = numbered("meter", "meter-m", met, {"window_ns": window_ms * MS, "period_ns": 100 * MS,
                                            "norm_ns": E.NORM_NS, "planned_slots": list(SC.PLANNED_SLOTS)}, u_perf=u_m,
                  mode=mode)
    bo = next(r for r in mj if r["event"] == "block_open")
    chk = next(r for r in mj if r["event"] == "session_check")
    bc = next(r for r in mj if r["event"] == "block_close")
    ropen = {s: next(r for r in rj if r["event"] == "open" and r["task"] == IDS[s]["task"]) for s in E.SIDES}
    # coordinator (closed table and the causal order of messages)
    co = [("run_start", {"run_id": RUN, "scenario_id": "t", "scenario_sha256": "0" * 64, "deployment": "local",
                         "only": None, "wire56_sha256": None}),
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
                                  "perf_resolution_ns": 1, "monotonic_resolution_ns": 1}))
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
    return {"coordinator.jsonl": cj, "recipient-r.jsonl": rj, "meter-m.jsonl": mj}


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
                self.assertEqual(E.dumps(E.evaluate_dir(d)), (d / "evaluation.json").read_text(encoding="utf-8"))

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
        self.assertEqual(E1.dumps(E1.evaluate_dir(STAND / "controls_run")),
                         (STAND / "controls_run" / "evaluation.json").read_text(encoding="utf-8"))
        self.assertEqual(E2.dumps(E2.evaluate_dir(STAND / "controls_run_v2")),
                         (STAND / "controls_run_v2" / "evaluation.json").read_text(encoding="utf-8"))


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
            try:
                ps, sa = start_node("service", dirs["service"], "wire56-3300")
                procs.append(ps)
                pm, ma = start_node("meter", dirs["meter"], "wire56-3300", {"STAND_SERVICE_ADDR": sa})
                procs.append(pm)
                pr, ra = start_node("recipient", dirs["recipient"], "wire56-3300")
                procs.append(pr)
                env = {k: v for k, v in os.environ.items() if not k.startswith("STAND_")}
                env.update({"STAND_RECIPIENT_ADDR": ra, "STAND_METER_ADDR": ma, "STAND_SERVICE_ADDR": sa})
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


if __name__ == "__main__":
    unittest.main()
