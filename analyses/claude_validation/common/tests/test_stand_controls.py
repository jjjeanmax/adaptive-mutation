"""stand/: rules of evaluate.py on invented journals, the stored control run, and a live run.

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_stand_controls -v

Classes Rules, Join, Norm and Pair build journals in memory (no processes, no network).
Class Stored re-evaluates stand/controls_run and compares with the stored evaluation.json.
Class Processes starts the programs as separate processes on 127.0.0.1; it is skipped with a
message when 127.0.0.1 cannot be bound, and a skip is not a pass.
Evidence kind: проверка программ на 127.0.0.1 (не опыт).
"""
import io
import json
import os
import random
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

import evaluate as E  # noqa: E402
import run_controls as RC  # noqa: E402

MS = 1_000_000
O = 10_000 * MS          # recipient open time (recipient clock)
M0 = 50_000 * MS         # meter block_open time (meter clock)
RUN, OP, BLOCK = "r1", "op", "B1"
PY = [sys.executable, "-X", "utf8", "-B"]


def ids(side, block=BLOCK, run=RUN):
    return {"run_id": run, "block": block, "session": f"s-{block}-{side}", "task": f"{block}-{side}", "operation": OP}


def journal(role, clock, items):
    """items: (mono_ns, event, fields); sorted by time (stable) and numbered."""
    out = []
    for n, (t, ev, f) in enumerate(sorted(items, key=lambda x: x[0]), 1):
        out.append({"event": ev, "role": role, "clock_id": clock, "seq": n, "mono_ns": t,
                    "wall_utc_ns": 1_800_000_000_000_000_000 + t, **f})
    return out


def parts_items(side, parts):
    """parts: (part, tick, ns after open)"""
    return [(O + at, "part", {**ids(side), "side": side, "part": p, "tick": tk, "payload_sha256": "x"})
            for p, tk, at in parts]


def build(reg=((1, 1, 100 * MS), (2, 2, 200 * MS), (3, 3, 300 * MS)), add=(), hb=None, close_at=None,
          lat=None, status=None, meter_close=True, drop_req=None, extra_recipient=()):
    rec = [(O - 50 * MS, "start", {"run_id": RUN, "block": BLOCK}),
           (O, "open", {**ids("regular"), "side": "regular"}),
           (O, "open", {**ids("additional"), "side": "additional"})]
    rec += parts_items("regular", reg) + parts_items("additional", add)
    hb = [O + k * 100 * MS for k in range(1, 34)] if hb is None else hb
    rec += [(t, "heartbeat", {"run_id": RUN, "block": BLOCK, "hb": i}) for i, t in enumerate(hb, 1)]
    if close_at is not None:
        rec.append((close_at, "close", {"run_id": RUN, "block": BLOCK}))
    rec += list(extra_recipient)
    lat = lat or {}
    status = status or {}
    met = [(M0, "block_open", {"run_id": RUN, "block": BLOCK, "duration_ns": 3300 * MS, "period_ns": 100 * MS,
                               "tasks": [{"side": s, **{k: v for k, v in ids(s).items() if k in ("session", "task", "operation")}}
                                         for s in ("regular", "additional")]})]
    issued = {}
    for s in ("regular", "additional"):
        issued[f"{BLOCK}-{s}"] = 33
        for n in range(1, 34):
            if drop_req == (s, n):
                continue
            sent = M0 + n * 100 * MS
            L = lat.get((s, n), 10 * MS)
            st = status.get((s, n), "ok")
            met.append((sent + L, "request", {**ids(s), "side": s, "request_id": f"{RUN}/{BLOCK}/{s}/{n:03d}",
                                              "req_seq": n, "sent_mono_ns": sent, "answered_mono_ns": sent + L,
                                              "latency_ns": L, "status": st, "violation": st != "ok" or L > 100 * MS}))
    if meter_close:
        met.append((M0 + 3500 * MS, "block_close", {"run_id": RUN, "block": BLOCK, "issued": issued}))
    coord = [(1, "run_start", {"run_id": RUN})] + [(2, "declare", {**ids(s), "side": s}) for s in ("regular", "additional")]
    return {"coordinator.jsonl": journal("coordinator", "coord-1", coord),
            "recipient-B1.jsonl": journal("recipient", "rcp-1", rec),
            "meter.jsonl": journal("meter", "met-1", met)}


C1_ADD = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 5, 500 * MS))
TWO_ADD = ((1, 3, 300 * MS), (2, 4, 400 * MS))


def task(res, side):
    return next(t for t in res["tasks"] if t["side"] == side)


def pair(res):
    return res["pairs"][0]


def renumber(recs):
    for n, r in enumerate(recs, 1):
        r["seq"] = n
    return recs


class Rules(unittest.TestCase):
    def test_third_part_after_fourth_attempt_is_delivered(self):
        add = list(C1_ADD)
        extra = [(O + 100 * MS, "refusal", {**ids("additional"), "side": "additional", "tick": 1, "part": 1, "status": 410}),
                 (O + 200 * MS, "renewal", {**ids("additional"), "side": "additional", "tick": 2})]
        t = task(E.evaluate_journals(build(add=add, extra_recipient=extra)), "additional")
        self.assertEqual(t["outcome"], "delivered")
        self.assertTrue(t["third_part_after_fourth_attempt"]["after"])
        self.assertEqual(t["third_part"]["tick"], 5)

    def test_third_part_exactly_at_deadline_is_delivered(self):
        add = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 30, E.DEADLINE_NS))
        t = task(E.evaluate_journals(build(add=add)), "additional")
        self.assertEqual(t["outcome"], "delivered")
        self.assertEqual(t["third_part"]["before_deadline_ms"], 0.0)

    def test_one_ns_after_deadline_with_full_observation_is_not_delivered(self):
        add = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 31, E.DEADLINE_NS + 1))
        t = task(E.evaluate_journals(build(add=add)), "additional")
        self.assertEqual(t["outcome"], "not_delivered")

    def test_one_ns_after_deadline_without_observation_is_unknown(self):
        add = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 31, E.DEADLINE_NS + 1))
        hb = [O + k * 100 * MS for k in range(1, 10)]
        t = task(E.evaluate_journals(build(add=add, hb=hb)), "additional")
        self.assertEqual(t["outcome"], "unknown")

    def test_two_parts_with_full_observation_is_not_delivered(self):
        t = task(E.evaluate_journals(build(add=TWO_ADD)), "additional")
        self.assertEqual(t["outcome"], "not_delivered")
        self.assertTrue(t["coverage"]["covers_deadline"])

    def test_heartbeats_stop_before_deadline_is_unknown(self):
        hb = [O + k * 100 * MS for k in range(1, 10)]   # last at 900 ms
        res = E.evaluate_journals(build(add=TWO_ADD, hb=hb))
        self.assertEqual(task(res, "additional")["outcome"], "unknown")
        self.assertEqual(task(res, "regular")["outcome"], "delivered")
        self.assertEqual(task(res, "additional")["coverage"]["last_observation_mono_ns"], O + 900 * MS)

    def test_gap_of_250_ms_covers_and_251_ms_does_not(self):
        hb = [O + k * 250 * MS for k in range(1, 13)]   # reaches exactly the deadline
        self.assertEqual(task(E.evaluate_journals(build(add=TWO_ADD, hb=hb)), "additional")["outcome"], "not_delivered")
        hb2 = [O + 100 * MS, O + 351 * MS + 1] + [O + 351 * MS + 1 + k * 100 * MS for k in range(1, 30)]
        t = task(E.evaluate_journals(build(add=TWO_ADD, hb=hb2)), "additional")
        self.assertEqual(t["outcome"], "unknown")
        self.assertGreater(t["coverage"]["max_gap_ns"], E.GAP_NS)

    def test_close_before_deadline_is_unknown_close_at_deadline_covers(self):
        hb = [O + k * 100 * MS for k in range(1, 29)]   # to 2800 ms
        early = build(add=TWO_ADD, hb=hb, close_at=O + 2900 * MS)
        self.assertEqual(task(E.evaluate_journals(early), "additional")["outcome"], "unknown")
        at = build(add=TWO_ADD, hb=hb + [O + 2900 * MS], close_at=O + 3000 * MS)
        self.assertEqual(task(E.evaluate_journals(at), "additional")["outcome"], "not_delivered")

    def test_repeated_part_counts_once(self):
        add = ((1, 3, 300 * MS), (1, 4, 400 * MS), (2, 5, 500 * MS))
        t = task(E.evaluate_journals(build(add=add)), "additional")
        self.assertEqual(t["parts_distinct"], [1, 2])
        self.assertEqual(t["outcome"], "not_delivered")

    def test_no_open_is_unknown(self):
        j = build()
        j["recipient-B1.jsonl"] = renumber([r for r in j["recipient-B1.jsonl"]
                                            if not (r["event"] == "open" and r["side"] == "additional")])
        self.assertEqual(task(E.evaluate_journals(j), "additional")["outcome"], "unknown")


class Join(unittest.TestCase):
    def refused(self, j, text):
        with self.assertRaises(E.JoinError) as cm:
            E.evaluate_journals(j)
        self.assertIn(text, str(cm.exception))

    def test_row_and_file_order_do_not_matter(self):
        base = E.evaluate_journals(build(add=C1_ADD))
        j = build(add=C1_ADD)
        rnd = random.Random(7)
        shuffled = {}
        for name in reversed(sorted(j)):
            recs = list(j[name])
            rnd.shuffle(recs)
            shuffled[name] = recs
        self.assertEqual(E.evaluate_journals(shuffled), base)

    def test_duplicate_open_refused(self):
        extra = [(O + 5 * MS, "open", {**ids("additional"), "side": "additional"})]
        self.refused(build(extra_recipient=extra), "duplicate open")

    def test_undeclared_task_refused(self):
        bad = {**ids("additional"), "task": "B1-other"}
        extra = [(O + 5 * MS, "part", {**bad, "side": "additional", "part": 1, "tick": 1})]
        self.refused(build(extra_recipient=extra), "undeclared task")

    def test_undeclared_run_refused(self):
        extra = [(O + 5 * MS, "heartbeat", {"run_id": "r2", "block": BLOCK, "hb": 0})]
        self.refused(build(extra_recipient=extra), "undeclared run/block")

    def test_duplicate_part_refused(self):
        add = ((1, 3, 300 * MS), (1, 3, 310 * MS))
        self.refused(build(add=add), "duplicate part")

    def test_duplicate_request_id_refused(self):
        j = build()
        m = j["meter.jsonl"]
        dup = dict(next(r for r in m if r["event"] == "request"))
        dup["mono_ns"] = m[-1]["mono_ns"]
        m.insert(len(m) - 1, dup)
        renumber(m)
        self.refused(j, "duplicate request_id")

    def test_duplicate_declaration_refused(self):
        j = build()
        c = j["coordinator.jsonl"]
        c.append({**c[-1]})
        renumber(c)
        self.refused(j, "duplicate declaration")

    def test_same_clock_in_two_files_refused(self):
        j = build()
        j["recipient-B2.jsonl"] = [dict(r) for r in j["recipient-B1.jsonl"]]
        self.refused(j, "appears in two journals")

    def test_part_on_other_clock_refused(self):
        j = build()
        j["recipient-X.jsonl"] = journal("recipient", "rcp-2", parts_items("additional", ((1, 3, 300 * MS),)))
        self.refused(j, "without an earlier open on the same clock")

    def test_seq_gap_refused(self):
        j = build()
        j["recipient-B1.jsonl"] = j["recipient-B1.jsonl"][:3] + j["recipient-B1.jsonl"][4:]
        self.refused(j, "seq is not 1..n")

    def test_side_differs_from_declaration_refused(self):
        extra = [(O + 5 * MS, "part", {**ids("additional"), "side": "regular", "part": 1, "tick": 1})]
        self.refused(build(extra_recipient=extra), "side differs")

    def test_recorded_violation_must_match_rule(self):
        j = build()
        r = next(r for r in j["meter.jsonl"] if r["event"] == "request")
        r["violation"] = True
        self.refused(j, "recorded violation disagrees")


class Norm(unittest.TestCase):
    def norm(self, side="additional", **kw):
        return task(E.evaluate_journals(build(**kw)), side)["norm"]

    def test_latency_exactly_100_ms_holds(self):
        self.assertEqual(self.norm(lat={("additional", 5): 100 * MS})["state"], "held")

    def test_latency_100_ms_plus_1_ns_is_violated_with_task_id(self):
        n = self.norm(lat={("additional", 5): 100 * MS + 1})
        self.assertEqual(n["state"], "violated")
        self.assertEqual(n["violations"][0]["task"], "B1-additional")
        self.assertEqual(n["violations"][0]["request_id"], "r1/B1/additional/005")

    def test_status_not_ok_is_violated(self):
        self.assertEqual(self.norm(status={("regular", 3): "timeout"}, side="regular")["state"], "violated")

    def test_missing_block_close_is_unknown(self):
        self.assertEqual(self.norm(meter_close=False)["state"], "unknown")

    def test_missing_request_is_unknown(self):
        n = self.norm(drop_req=("additional", 7))
        self.assertEqual(n["state"], "unknown")
        self.assertTrue(n["incomplete"])

    def test_violation_with_incomplete_observation_is_violated(self):
        self.assertEqual(self.norm(meter_close=False, lat={("additional", 2): 150 * MS})["state"], "violated")


class Pair(unittest.TestCase):
    def test_success(self):
        self.assertEqual(pair(E.evaluate_journals(build(add=TWO_ADD)))["pair_outcome"], "success")

    def test_both_delivered_not_successful(self):
        self.assertEqual(pair(E.evaluate_journals(build(add=C1_ADD)))["pair_outcome"], "not_successful")

    def test_unknown_additional_gives_unknown(self):
        hb = [O + k * 100 * MS for k in range(1, 10)]
        p = pair(E.evaluate_journals(build(add=TWO_ADD, hb=hb)))
        self.assertEqual((p["regular"], p["additional"], p["pair_outcome"]), ("delivered", "unknown", "unknown"))

    def test_unknown_norm_gives_unknown(self):
        self.assertEqual(pair(E.evaluate_journals(build(add=TWO_ADD, meter_close=False)))["pair_outcome"], "unknown")

    def test_known_false_component_outweighs_unknown(self):
        hb = [O + k * 100 * MS for k in range(1, 10)]   # additional becomes unknown
        j = build(add=TWO_ADD, hb=hb, lat={("regular", 3): 300 * MS})   # regular norm violated
        p = pair(E.evaluate_journals(j))
        self.assertEqual(p["additional"], "unknown")
        self.assertEqual(p["norm_regular"], "violated")
        self.assertEqual(p["pair_outcome"], "not_successful")


RUN_DIR = STAND / "controls_run"


class Stored(unittest.TestCase):
    def setUp(self):
        if not (RUN_DIR / "evaluation.json").is_file():
            self.skipTest("stand/controls_run is not present")

    def test_reevaluation_equals_stored_json(self):
        stored = json.loads((RUN_DIR / "evaluation.json").read_text(encoding="utf-8"))
        again = E.evaluate_dir(RUN_DIR)
        self.assertEqual(json.loads(E.dumps(again)), stored)
        self.assertEqual(E.dumps(again), (RUN_DIR / "evaluation.json").read_text(encoding="utf-8"))

    def test_recount_command_reproduces_stored_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "ev.json"
            r = subprocess.run(PY + [str(STAND / "evaluate.py"), str(RUN_DIR), "--out", str(out)],
                               capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(out.read_bytes(), (RUN_DIR / "evaluation.json").read_bytes())

    def test_expected_results_reproduced(self):
        ev = json.loads((RUN_DIR / "evaluation.json").read_text(encoding="utf-8"))
        scen = json.loads((RUN_DIR / "scenario.json").read_text(encoding="utf-8"))
        checks = RC.check_expectations(ev, scen)
        self.assertTrue(all(c["ok"] for c in checks), [c for c in checks if not c["ok"]])
        stored = json.loads((RUN_DIR / "expectations.json").read_text(encoding="utf-8"))
        self.assertEqual(stored["checks"], json.loads(json.dumps(checks)))
        self.assertTrue(stored["all_reproduced"])
        self.assertEqual(ev["evidence_kind"], "проверка программ на 127.0.0.1 (не опыт)")

    def test_scenario_copy_equals_input(self):
        self.assertEqual((RUN_DIR / "scenario.json").read_bytes(), (STAND / "scenario_controls.json").read_bytes())

    def test_no_absolute_machine_paths_stored(self):
        import re
        pat = re.compile(r"[A-Za-z]:[\\/]|/home/|/Users/|\\\\Users\\\\")
        for p in RUN_DIR.rglob("*"):
            if p.is_file():
                self.assertIsNone(pat.search(p.read_text(encoding="utf-8")), p.name)


def can_bind():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
        return True
    except OSError:
        return False


class Processes(unittest.TestCase):
    def test_runner_refuses_existing_dir(self):
        with tempfile.TemporaryDirectory() as d:
            with redirect_stderr(io.StringIO()):
                self.assertEqual(RC.main([d]), 2)
            self.assertEqual(os.listdir(d), [])

    def test_process_refuses_existing_journal(self):
        with tempfile.TemporaryDirectory() as d:
            j = Path(d) / "recipient-X.jsonl"
            j.write_text("old\n", encoding="utf-8")
            r = subprocess.run(PY + [str(STAND / "recipient.py"), "--journal", str(j), "--run-id", "r", "--block", "b"],
                               capture_output=True, text=True, encoding="utf-8", timeout=30)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("refusing an existing journal", r.stderr)
            self.assertEqual(j.read_text(encoding="utf-8"), "old\n")

    def test_evaluate_refuses_existing_out(self):
        if not (RUN_DIR / "evaluation.json").is_file():
            self.skipTest("stand/controls_run is not present")
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "x.json"
            out.write_text("keep", encoding="utf-8")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(E.main([str(RUN_DIR), "--out", str(out)]), 2)
            self.assertEqual(out.read_text(encoding="utf-8"), "keep")

    def test_live_run_reproduces_both_controls(self):
        if not can_bind():
            self.skipTest("cannot bind 127.0.0.1 here; live run not executed")
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            r = subprocess.run(PY + [str(STAND / "run_controls.py"), str(out)],
                               capture_output=True, text=True, encoding="utf-8", timeout=180)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            exp = json.loads((out / "expectations.json").read_text(encoding="utf-8"))
            self.assertTrue(exp["all_reproduced"])
            pairs = {p["block"]: p for p in json.loads((out / "evaluation.json").read_text(encoding="utf-8"))["pairs"]}
            self.assertEqual(pairs["C1"]["additional"], "delivered")
            self.assertEqual((pairs["C2"]["regular"], pairs["C2"]["additional"], pairs["C2"]["pair_outcome"]),
                             ("delivered", "unknown", "unknown"))
            self.assertEqual(len(list((out / "journals").glob("*.jsonl"))), 9)


if __name__ == "__main__":
    unittest.main()
