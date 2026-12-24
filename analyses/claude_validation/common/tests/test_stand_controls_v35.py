"""stand/ version 3.5 (Codex message 66, item 2): the base module of evaluate_v35 (evaluate_v3.py with stand-v3.5
accepted), the loop records (policy assignment, controller, forecasts, applied action, readiness, CPU of the test
service, independent registration of the additional task) and the joint outcome of each block.

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_stand_controls_v35 -v

Base35 checks the base module (pinned SHA-256, counted substitutions, all 17 stored evaluation.json of versions
3.1-3.4 reproduced byte for byte both by evaluate_v3 and by the base module, evaluate_v3 of other programs untouched,
the identifier rule of 3.5 inactive for 3.1-3.4).  StandV35Synthetic builds invented stand-v3.5 journals (build35: the
build34 block of the version-3.4 tests turned into stand-v3.5 plus invented loop journals; no processes) and checks
each rule with positive and negative cases.  StoredV35 re-evaluates stand/controls_run_v35 and compares with the
stored files byte for byte.  ProcessesV35 runs two blocks of run_controls_v35.py as separate processes on 127.0.0.1
only; it is skipped with a message when 127.0.0.1 cannot be bound, and a skip is not a pass.
Evidence kind: проверка программ на 127.0.0.1 (не опыт).
"""
import copy
import hashlib
import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
TESTS = Path(__file__).resolve().parent
STAND = TESTS.parent / "stand"
for p in (STAND, TESTS):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import evaluate_v3 as E  # noqa: E402
import evaluate_v35 as V  # noqa: E402
import loop_v35 as LP  # noqa: E402
import run_controls_v35 as RC35  # noqa: E402
import stand_common_v3 as SC  # noqa: E402
import test_stand_controls_v3 as T  # noqa: E402

MS = 1_000_000
RUN, BLK = T.RUN, T.BLK
RUN_DIR = STAND / "controls_run_v35"
EXPECTED = json.loads((STAND / "expected_v35.json").read_text(encoding="utf-8"))
CTL, FOR, EXE, GRD, REGS = "controller-c35", "forecaster-f35", "executor-e35", "guarded-g35", "registrar-r35"
DS_SHA, AP_SHA = "a" * 64, "b" * 64
DEC, F_LOAD, F_PHASE, SMP, WRONG = (T.h(x) for x in ("dec", "fload", "fphase", "sample", "wrong"))


def h(x):
    return T.h(x)


def loop_journal(role, clock, items):
    recs = T.numbered(role, clock, items, {})
    recs[0]["journal_format"] = V.FORMAT_V35
    recs[0]["clock_source"] = T.cs34()
    return recs


def renumber_coordinator(co):
    """seq 1..n in list order, perf/mono strictly increasing; then the seal boundary and run_end again."""
    for n, r in enumerate(co, 1):
        r["seq"] = n
        t = T.C0 + n * MS
        r["perf_ns"] = r["mono_ns"] = t
        r["wall_utc_ns"] = 1_800_000_000_000_000_000 + t


def reseal(co):
    """After a change of a coordinator record: the seal boundary and run_end again."""
    assert co[-2]["event"] == "seal"
    del co[-2]
    end = co[-1]
    for k in ("seal_from_bytes", "seal_to_bytes", "seal_chain_sha256"):
        end.pop(k, None)
    end["seq"] -= 1
    T.seal_coordinator(co)


def build34_shared(share=("session",), **kw):
    """build34 with the additional task sharing the given identifiers of the regular task; the shared table T.IDS is
    restored afterwards.  Returns (journals in stand-v3.4, ids)."""
    saved = copy.deepcopy(T.IDS)
    for f in share:
        T.IDS["additional"][f] = T.IDS["regular"][f]
    try:
        j = T.build34(**kw)
    finally:
        T.IDS.clear()
        T.IDS.update(saved)
    ids = {s: {**saved[s]} for s in saved}
    for f in share:
        ids["additional"][f] = ids["regular"][f]
    return j, ids


def build35(policy="direct_rule", action=None, phase=None, elapsed_ms=60, lose_decision=False, wrong_bind=False,
            late_input=False, registrar=("additional", "not_delivered"), drop_hello=(), cover_conf=True,
            same_session=False, assignment_policy=None, node_cpu_value=None, ready_ns_shift=0, controller_close=True,
            load=800, drop_cover=(), share=None, **kw):
    """One block (build34) as stand-v3.5 journals plus invented loop journals. Returns (journals, loop, assignment).
    load: the declared load forecast (permille); drop_cover: sides whose coordinator coverage_confirmed is removed
    (cover_conf=False is drop_cover=("additional",)); share: identifiers the additional task shares with the regular
    task (same_session=True is share=("session",))."""
    share = share if share is not None else (("session",) if same_session else ())
    if share:
        j, ids = build34_shared(share, **kw)
    else:
        j = T.build34(**kw)
        ids = copy.deepcopy(T.IDS)
    for recs in j.values():
        recs[0]["journal_format"] = V.FORMAT_V35
    co = j["coordinator.jsonl"]
    co.pop()                          # run_end
    co.pop()                          # seal
    drop = set(drop_cover) | ({"additional"} if not cover_conf else set())
    for side in drop:
        co[:] = [r for r in co if not (r["event"] == "coverage_confirmed" and r["task"] == ids[side]["task"])]
    assign_bytes = json.dumps({"assignment_id": "t", "blocks": {"C9": assignment_policy or policy}}).encode()
    for r in co:
        if r["event"] == "run_start":
            r.update(assignment_file="assignment.json", assignment_sha256=hashlib.sha256(assign_bytes).hexdigest(),
                     expectations_file=None, expectations_sha256=None)
        if r["event"] == "declare_block":
            r.update(policy=policy, policy_available_to_controller=policy != "reference_phase")

    def rec(event, **f):
        return {"event": event, "role": "coordinator", "clock_id": "coordinator-c", "seq": 0, "perf_ns": 0,
                "mono_ns": 0, "wall_utc_ns": 0, "mode": T.MODE, **f}

    hellos = [rec("loop_hello", node_role=role, node_clock_id=clock, python="3.12.3", node_mode=T.MODE,
                  perf_resolution_ns=100, monotonic_resolution_ns=100, clock_source=T.cs34(),
                  host_label=SC.LOOPBACK_LABEL)
              for role, clock in (("guarded", GRD), ("forecaster", FOR), ("executor", EXE), ("controller", CTL))
              if role not in drop_hello]
    i = next(n for n, r in enumerate(co) if r["event"] == "block_start")
    co[i:i] = hellos
    i = next(n for n, r in enumerate(co) if r["event"] == "clients_go") + 1
    act = action or LP.decide(policy, load, phase or ("active" if policy == "reference_phase" else "quiet"))
    co[i:i] = [rec("decide_sent", run_id=RUN, block=BLK, policy=policy, message_sha256=DS_SHA),
               rec("decide_reply", run_id=RUN, block=BLK, reply_status="ok", controller_clock_id=CTL, decision_id=DEC,
                   action=act)]
    if registrar is not None and "registrar" not in drop_hello:
        i = next(n for n, r in enumerate(co) if r["event"] == "block_end") + 1
        co[i:i] = [rec("loop_hello", node_role="registrar", node_clock_id=REGS, python="3.12.3", node_mode=T.MODE,
                       perf_resolution_ns=100, monotonic_resolution_ns=100, clock_source=T.cs34(),
                       host_label=SC.LOOPBACK_LABEL),
                   rec("registrar_done", run_id=RUN, registrar_clock_id=REGS, records=1, reply_status="done")]
    co.append(rec("run_end", run_id=RUN, completed=True))
    renumber_coordinator(co)
    T.seal_coordinator(co)
    # loop journals
    with_phase = policy in ("phase_rule", "reference_phase")
    ph = phase or ("active" if policy == "reference_phase" else "quiet")
    pkind = "reference" if policy == "reference_phase" else "estimate"
    g = [(1000 * MS, "cpu_sample", {"run_id": RUN, "block": BLK, "sample_id": SMP, "process_cpu_ns": 7 * MS,
                                    "cpu_kind": "process_cpu_time", "cpu_function": "time.process_time_ns",
                                    "node_cpu": {**LP.NODE_CPU, "value": node_cpu_value}})]
    if act == "switch_variant":
        g.append((1001 * MS, "variant_set", {"run_id": RUN, "block": BLK, "decision_id": DEC, "previous": 0,
                                             "variant": 1, "settle_ms": 20}))
    g.append((1002 * MS, "close", {}))
    gj = loop_journal("guarded", GRD, g)
    f = [(1 * MS, "stub_set", {"run_id": RUN, "block": BLK, "load_permille": load, "horizon_ms": 1000,
                               "phase_estimate": "quiet", "reference_phase": "active"}),
         (2 * MS, "load_forecast", {"run_id": RUN, "block": BLK, "forecast_id": F_LOAD, "value_permille": load,
                                    "horizon_ms": 1000, "basis": "declared_stub", "source_role": "guarded",
                                    "source_clock_id": GRD, "sample_id": SMP, "sample_seq": 2,
                                    "source_process_cpu_ns": 7 * MS})]
    if with_phase:
        f.append((3 * MS, "phase_estimate", {"run_id": RUN, "block": BLK, "forecast_id": F_PHASE, "phase": ph,
                                             "kind": pkind, "available_to_controller": pkind == "estimate",
                                             "basis": "declared_stub"}))
    f.append((4 * MS, "close", {}))
    fj = loop_journal("forecaster", FOR, f)
    t0 = 5000 * MS
    c = [(t0, "decide_received", {"run_id": RUN, "block": BLK, "policy": policy, "message_sha256": DS_SHA}),
         (t0 + 10 * MS, "forecast_received", {"run_id": RUN, "block": BLK, "kind": "load", "forecast_id": F_LOAD,
                                              "forecaster_clock_id": FOR, "value": load})]
    inputs = [F_LOAD]
    if with_phase:
        c.append((t0 + (30 if late_input else 12) * MS, "forecast_received",
                  {"run_id": RUN, "block": BLK, "kind": "phase", "forecast_id": F_PHASE, "forecaster_clock_id": FOR,
                   "value": ph}))
        inputs.append(F_PHASE)
    if not lose_decision:
        c.append((t0 + 20 * MS, "decision", {"run_id": RUN, "block": BLK, "decision_id": DEC, "policy": policy,
                                             "action": act, "inputs": inputs, "rule": LP.RULE_TEXT[policy]}))
    c.append((t0 + 21 * MS, "decision_sent", {"run_id": RUN, "block": BLK, "decision_id": DEC,
                                              "message_sha256": AP_SHA}))
    c.append((t0 + elapsed_ms * MS, "action_ack", {"run_id": RUN, "block": BLK, "decision_id": DEC,
                                                   "reply_status": "ok", "executor_clock_id": EXE, "applied_seq": 3,
                                                   "readiness_seq": 4}))
    if controller_close:
        c.append((t0 + (elapsed_ms + 1) * MS, "close", {}))
    cj = loop_journal("controller", CTL, c)
    applied_t = 7000 * MS
    sw = act == "switch_variant"
    e = [(applied_t - MS, "apply_received", {"run_id": RUN, "block": BLK, "decision_id": DEC, "action": act,
                                             "message_sha256": AP_SHA}),
         (applied_t, "action_applied", {"run_id": RUN, "block": BLK, "decision_id": WRONG if wrong_bind else DEC,
                                        "action": act, "guarded_clock_id": GRD if sw else None,
                                        "variant_seq": 3 if sw else None, "delay_injected_ms": 0}),
         (applied_t + 30 * MS, "readiness", {"run_id": RUN, "block": BLK, "decision_id": WRONG if wrong_bind else DEC,
                                             "applied_seq": 3, "first_ok_perf_ns": applied_t + 25 * MS,
                                             "ready_ns": 25 * MS + ready_ns_shift, "attempts": 3, "status": "ready",
                                             "probe_period_ms": 2}),
         (applied_t + 31 * MS, "close", {})]
    ej = loop_journal("executor", EXE, e)
    loop = {f"{CTL}.jsonl": cj, f"{FOR}.jsonl": fj, f"{EXE}.jsonl": ej, f"{GRD}.jsonl": gj}
    if registrar is not None:
        side, outcome = registrar
        loop[f"{REGS}.jsonl"] = loop_journal("registrar", REGS, [
            (1 * MS, "outcome_registered", {**ids[side], "side": side, "outcome": outcome, "source_id": REGS,
                                            "basis": "control_record_known_outcome"}),
            (2 * MS, "close", {})])
    return j, {k: {"records": v, "raw": None} for k, v in loop.items()}, {"file": "assignment.json",
                                                                         "bytes": assign_bytes}


def ev35(parts):
    j, loop, assign = parts
    return V.evaluate_journals_v35(j, loop, assign)


def lblock(res):
    return res["loop"]["blocks"][0]


def jblock(res):
    return res["joint"]["blocks"][0]


def fkinds(res):
    return sorted({f["kind"] for f in res["loop"]["failures"]})


class Base35(unittest.TestCase):
    def test_pinned_source_and_counted_substitutions(self):
        self.assertEqual(hashlib.sha256((STAND / "evaluate_v3.py").read_bytes()).hexdigest(), V.BASE_SHA256)
        self.assertEqual([c for _, _, c in V.SUBSTITUTIONS], [8, 1, 1])
        self.assertEqual(V.M.FORMATS[-1], "stand-v3.5")
        self.assertEqual(E.FORMATS, ("stand-v3.1", "stand-v3.2", "stand-v3.3", "stand-v3.4"))
        self.assertNotIn("stand-v3.5", E.SCHEMAS)
        self.assertIsNot(V.M, E)

    def test_other_source_or_count_refused(self):
        with mock.patch.object(V, "BASE_SHA256", "0" * 64):
            with self.assertRaises(V.Refused):
                V.load_base()
        with mock.patch.object(V, "SUBSTITUTIONS", (('== "stand-v3.4"', " in _V34_FAMILY", 7),)):
            with self.assertRaises(V.Refused):
                V.load_base()

    def test_stored_v3x_evaluations_reproduced_by_the_base_module(self):
        """Every stored evaluation.json of versions 3.1-3.4 (controls_run_v3: 8, v32: 1, v33: 1, v34: 7), byte for
        byte, both by evaluate_v3 and by the base module of evaluate_v35 (which carries the identifier rule of 3.5)."""
        found = sorted(p for p in STAND.glob("controls_run_v3*/**/evaluation.json")
                       if p.relative_to(STAND).parts[0] != "controls_run_v35")
        per_dir = {}
        for p in found:
            per_dir[p.relative_to(STAND).parts[0]] = per_dir.get(p.relative_to(STAND).parts[0], 0) + 1
        self.assertEqual(per_dir, {"controls_run_v3": 8, "controls_run_v32": 1, "controls_run_v33": 1,
                                   "controls_run_v34": 7})
        for p in found:
            with self.subTest(run=p.parent.relative_to(STAND).as_posix()):
                stored = p.read_bytes()
                self.assertEqual(E.dumps(E.evaluate_dir(p.parent)).encode("utf-8"), stored)
                self.assertEqual(V.M.dumps(V.M.evaluate_dir(p.parent)).encode("utf-8"), stored)

    def test_identifier_rule_of_35_inactive_for_earlier_formats(self):
        used = V.Counter({("session", "s"): 2})
        self.assertIs(V._v35_identifier_use(used, {}, "stand-v3.4"), used)
        j, _ = build34_shared(("session",))
        for mod in (E, V.M):
            with self.subTest(module=mod.__name__):
                with self.assertRaisesRegex(mod.JoinError, r"session '[0-9a-f]{32}' is not unique in the run"):
                    mod.evaluate_journals(copy.deepcopy(j))

    def test_schema_v35_extends_v34_only_for_the_coordinator(self):
        for role in ("recipient", "meter", "service", "client"):
            self.assertEqual(V.M.SCHEMA_V35[role], V.M.SCHEMA_V34[role])
        new = set(V.M.SCHEMA_V35["coordinator"]) - set(V.M.SCHEMA_V34["coordinator"])
        self.assertEqual(new, {"loop_hello", "loop_fault", "decide_sent", "decide_reply", "registrar_done"})


class StandV35Synthetic(unittest.TestCase):
    def test_baseline_each_policy(self):
        for policy, act, phase in (("control_no_change", "no_change", None), ("direct_rule", "switch_variant", None),
                                   ("phase_rule", "no_change", ["estimate", "quiet", True]),
                                   ("reference_phase", "switch_variant", ["reference", "active", False])):
            with self.subTest(policy=policy):
                res = ev35(build35(policy=policy))
                self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
                self.assertEqual(fkinds(res), [])
                b = lblock(res)
                self.assertEqual((b["action"], b["chain"], b["action_deadline"]["state"], b["assignment"]),
                                 (act, "complete", "held", "verified"))
                self.assertEqual(RC35._phase(b), phase)
                self.assertTrue(b["usable_for_policy_comparison"])
                self.assertEqual(b["load_forecast"]["value_permille"], 800)
                self.assertEqual(b["readiness"]["ready_ns"], 25 * MS)
                self.assertEqual([x["node_cpu"]["status"] for x in b["cpu"]], ["not_measured"])
                self.assertEqual(b["diagnostic_policy"], policy == "reference_phase")
                jb = jblock(res)
                self.assertEqual((jb["sides"]["regular"]["goal"], jb["sides"]["additional"]["goal"], jb["joint"]),
                                 ("delivered", "not_delivered_confirmed", "confirmed"))
                self.assertEqual(res["registrar"]["rows"][0]["agreement"], "agree")
                self.assertTrue(res["integrity_v35"]["accepted"])

    def test_times_kept_per_clock(self):
        b = lblock(ev35(build35()))
        self.assertEqual({k: v["clock_id"] if isinstance(v, dict) else [x["clock_id"] for x in v]
                          for k, v in b["times"].items()},
                         {"measured_at": GRD, "received_at": [CTL], "decided_at": CTL, "applied_at": EXE,
                          "ready_at": EXE})
        self.assertEqual(b["received_to_decision_ns"], 10 * MS)
        self.assertEqual(b["action_deadline"]["elapsed_ns"], 60 * MS)

    def test_assignment_mismatch(self):
        res = ev35(build35(assignment_policy="phase_rule"))
        self.assertIn("assignment", fkinds(res))
        self.assertFalse(lblock(res)["usable_for_policy_comparison"])
        j, loop, a = build35()
        a = {**a, "bytes": a["bytes"] + b" "}
        self.assertEqual(V.evaluate_journals_v35(j, loop, a)["loop"]["assignment"]["status"], "sha256_differs")

    def test_decision_record_lost(self):
        res = ev35(build35(lose_decision=True))
        self.assertEqual(fkinds(res), ["decision_record_lost"])
        self.assertEqual(lblock(res)["chain"], "decision_record_lost")
        self.assertTrue(res["integrity"]["accepted"])
        self.assertEqual(jblock(res)["joint"], "confirmed")       # the task goals do not depend on the loop record
        # the controller journal ends without close: the missing decision is unknown, not a failure
        res = ev35(build35(lose_decision=True, controller_close=False))
        self.assertEqual(fkinds(res), [])
        self.assertEqual(lblock(res)["chain"], "incomplete")
        self.assertIn("decision", lblock(res)["missing"])

    def test_binding_error(self):
        res = ev35(build35(wrong_bind=True))
        self.assertEqual(fkinds(res), ["binding"])
        self.assertEqual(lblock(res)["chain"], "unbound")
        self.assertFalse(lblock(res)["usable_for_policy_comparison"])
        self.assertEqual({f["clock_id"] for f in res["loop"]["failures"]}, {EXE, CTL})

    def test_input_received_after_decision(self):
        res = ev35(build35(policy="phase_rule", late_input=True))
        self.assertEqual(fkinds(res), ["received_after_decision"])
        self.assertEqual(lblock(res)["chain"], "failed")

    def test_policy_inputs_and_rule(self):
        res = ev35(build35(policy="direct_rule", action="no_change"))
        self.assertEqual(fkinds(res), ["decision_rule"])
        j, loop, a = build35(policy="phase_rule")
        for r in j["coordinator.jsonl"]:            # declared direct_rule but the decision used a phase estimate
            if r["event"] in ("declare_block", "decide_sent"):
                r["policy"] = "direct_rule"
        for r in loop[f"{CTL}.jsonl"]["records"]:
            if r.get("policy"):
                r["policy"] = "direct_rule"
        a = {**a, "bytes": json.dumps({"assignment_id": "t", "blocks": {"C9": "direct_rule"}}).encode()}
        for r in j["coordinator.jsonl"]:
            if r["event"] == "run_start":
                r["assignment_sha256"] = hashlib.sha256(a["bytes"]).hexdigest()
        reseal(j["coordinator.jsonl"])
        res = V.evaluate_journals_v35(j, loop, a)
        self.assertIn("policy_inputs", fkinds(res))

    def test_action_deadline_boundaries(self):
        u = 100
        for elapsed_ns, state in ((250 * MS - u, "held"), (250 * MS, "unknown"), (250 * MS + u, "unknown"),
                                  (250 * MS + u + 1, "violated")):
            with self.subTest(elapsed_ns=elapsed_ns):
                j, loop, a = build35()
                c = loop[f"{CTL}.jsonl"]["records"]
                ack = next(r for r in c if r["event"] == "action_ack")
                t0 = next(r for r in c if r["event"] == "decide_received")["perf_ns"]
                ack["perf_ns"] = ack["mono_ns"] = t0 + elapsed_ns
                c[-1]["perf_ns"] = c[-1]["mono_ns"] = t0 + elapsed_ns + 1
                b = lblock(V.evaluate_journals_v35(j, loop, a))
                self.assertEqual(b["action_deadline"]["state"], state)
                self.assertEqual(b["usable_for_policy_comparison"], state == "held")

    def test_readiness_recount(self):
        self.assertEqual(fkinds(ev35(build35(ready_ns_shift=1))), ["readiness_recount"])

    def test_unregistered_loop_journal(self):
        res = ev35(build35(drop_hello=("executor",)))
        self.assertEqual(fkinds(res), ["loop_registration"])
        self.assertEqual(res["loop"]["registration"]["executor"]["status"], "not_registered")
        self.assertEqual(lblock(res)["chain"], "incomplete")
        j, loop, a = build35()
        del loop[f"{GRD}.jsonl"]
        res = V.evaluate_journals_v35(j, loop, a)
        self.assertIn("loop_journal_missing", fkinds(res))

    def test_node_cpu_value_refused(self):
        self.assertEqual(fkinds(ev35(build35(node_cpu_value=5))), ["loop_schema"])

    def test_loop_journal_of_another_format_refused(self):
        j, loop, a = build35()
        loop[f"{CTL}.jsonl"]["records"][0]["journal_format"] = "stand-v3.4"
        with self.assertRaises(V.Refused):
            V.evaluate_journals_v35(j, loop, a)

    def test_registrar_agreement(self):
        self.assertEqual(ev35(build35(registrar=("additional", "delivered")))["registrar"]["rows"][0]["agreement"],
                         "disagree")
        res = ev35(build35(registrar=None))
        self.assertEqual(res["registrar"]["rows"][0]["agreement"], "not_registered")
        self.assertEqual(jblock(res)["sides"]["additional"]["goal"], "not_delivered_confirmed")
        # an absent registration never means 'not delivered'
        res = ev35(build35(registrar=None, add=T.C1_ADD))
        self.assertEqual(res["registrar"]["rows"][0]["agreement"], "not_registered")
        self.assertEqual(jblock(res)["sides"]["additional"]["goal"], "delivered")
        res = ev35(build35(registrar=("regular", "delivered")))     # a record of the regular task: not compared
        self.assertEqual(res["registrar"]["rows"][0]["agreement"], "not_registered")
        self.assertEqual(fkinds(res), [])

    def test_registrar_record_of_no_declared_task(self):
        j, loop, a = build35()
        loop[f"{REGS}.jsonl"]["records"][1]["task"] = h("nosuchtask")
        res = V.evaluate_journals_v35(j, loop, a)
        self.assertEqual(fkinds(res), ["binding"])
        self.assertEqual(res["registrar"]["rows"][0]["agreement"], "not_registered")

    def test_coordinator_confirmation_lost_incomplete(self):
        res = ev35(build35(cover_conf=False))
        s = jblock(res)["sides"]["additional"]
        self.assertEqual((s["reconciliation"], s["goal"], jblock(res)["joint"]), ("incomplete", "unknown", "open"))
        self.assertIsNotNone(s["recipient_reading"]["deadline_covered"])
        self.assertIsNone(s["coordinator_confirmation"])
        self.assertEqual(s["recipient_reading"]["outcome"], "not_delivered")     # base rule of 3.4: recipient only
        self.assertTrue(s["base_disagrees"])

    def test_coordinator_confirmation_of_another_record_incomplete(self):
        j, loop, a = build35()
        cc = next(r for r in j["coordinator.jsonl"] if r["event"] == "coverage_confirmed"
                  and r["task"] == T.IDS["additional"]["task"])
        cc["covered_seq"] += 1
        reseal(j["coordinator.jsonl"])
        s = jblock(V.evaluate_journals_v35(j, loop, a))["sides"]["additional"]
        self.assertEqual((s["reconciliation"], s["goal"]), ("incomplete", "unknown"))
        self.assertFalse(s["coordinator_confirmation"]["matches"])

    def test_additional_delivered_regular_not_delivered_confirmed(self):
        """A1 of the stored run: the regular task has two parts and its reconciliation is complete."""
        res = ev35(build35(reg=T.REG[:2], add=T.C1_ADD, registrar=("additional", "delivered")))
        jb = jblock(res)
        self.assertEqual((jb["sides"]["regular"]["goal"], jb["sides"]["additional"]["goal"], jb["joint"],
                          jb["joint_reason"]), ("not_delivered_confirmed", "delivered", "excluded",
                                                "additional_delivered"))
        self.assertEqual(res["registrar"]["rows"][0]["agreement"], "agree")

    def test_additional_delivered_regular_still_open(self):
        """The exact case of Codex (message 66): the additional task is delivered while the result of the regular
        task is still open (two parts at the recipient, the coordinator's coverage_confirmed of the regular task
        absent).  Expected: regular goal unknown, regular reconciliation incomplete, the recipient's readings kept,
        joint excluded because the additional task was delivered."""
        res = ev35(build35(reg=T.REG[:2], add=T.C1_ADD, registrar=("additional", "delivered"),
                           drop_cover=("regular",)))
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        jb = jblock(res)
        reg, add = jb["sides"]["regular"], jb["sides"]["additional"]
        self.assertEqual((reg["goal"], reg["reconciliation"]), ("unknown", "incomplete"))
        self.assertIsNone(reg["coordinator_confirmation"])
        self.assertEqual(reg["coordinator_confirmation_records"], 0)
        self.assertEqual(reg["recipient_reading"]["outcome"], "not_delivered")      # kept, not replaced
        self.assertIsNotNone(reg["recipient_reading"]["deadline_covered"])
        self.assertEqual(reg["recipient_reading"]["parts_matching"], [1, 2])
        self.assertTrue(reg["base_disagrees"])
        self.assertEqual((add["goal"], add["reconciliation"]), ("delivered", "complete"))
        self.assertEqual((jb["joint"], jb["joint_reason"]), ("excluded", "additional_delivered"))
        row = res["registrar"]["rows"][0]
        self.assertEqual((row["agreement"], row["additional_goal"]), ("agree", "delivered"))

    def test_late_completion_of_the_regular_task(self):
        late = ((1, 1, 100 * MS), (2, 2, 200 * MS), (3, 31, 3100 * MS))
        jb = jblock(ev35(build35(reg=late)))
        self.assertEqual((jb["sides"]["regular"]["goal"], jb["joint"], jb["joint_reason"]),
                         ("not_delivered_confirmed", "excluded", "regular_not_delivered"))

    def test_two_parallel_tasks_of_one_session(self):
        """S1 of expected_v35.json, declared before any run: the two tasks of the block share the session; expected:
        the outcomes kept apart (they differ in task, the fourth element of the key), joint outcome confirmed.
        The base rules of 3.4 refuse such journals ('session ... is not unique in the run'); the rule of 3.5 added
        after the declaration (_v35_identifier_use, a separately counted substitution) accepts a repeated session
        when each (session, task) pair is unique.  Checked only on invented journals: the wire path of 3.4
        (adapter_v3.check_block in meter_v3, check_exchange in run_controls_v3) refuses a repeated identifier in
        a block, so a live run would need a change of that path."""
        exp = EXPECTED["synthetic"]["S1"]                                           # as declared, unchanged
        j, loop, a = build35(same_session=True)
        tasks = [r for r in j["coordinator.jsonl"] if r["event"] == "declare"]
        self.assertEqual(len({r["session"] for r in tasks}), 1)
        self.assertEqual(len({r["task"] for r in tasks}), 2)
        res = V.evaluate_journals_v35(j, loop, a)
        self.assertTrue(res["integrity"]["accepted"], res["integrity"]["failures"])
        out = {t["side"]: t for t in res["tasks"]}
        self.assertEqual(out["regular"]["key"]["session"], out["additional"]["key"]["session"])
        self.assertNotEqual(out["regular"]["key"]["task"], out["additional"]["key"]["task"])
        jb = jblock(res)
        got = {"base_regular": out["regular"]["outcome"], "base_additional": out["additional"]["outcome"],
               "regular_goal": jb["sides"]["regular"]["goal"], "additional_goal": jb["sides"]["additional"]["goal"],
               "joint": jb["joint"]}
        self.assertEqual(got, {k: v for k, v in exp.items() if k != "note"})
        self.assertEqual([r["agreement"] for r in res["registrar"]["rows"]], ["agree"])
        self.assertEqual(fkinds(res), [])
        self.assertEqual(T.IDS["additional"]["session"], T.h("additionals"))      # the shared table is restored

    def test_only_the_session_may_repeat_in_35(self):
        """The rule of 3.5 allows only the session to repeat, and only when each (session, task) pair is unique.
        Counts: a repeated (session, task) pair keeps the count 2 (refused); a shared session with two tasks counts
        1.  Journals: a shared operation (with or without a shared session) is still a refusal of the recount; a
        shared task is refused earlier by the base (the digests of its parts repeat).  A refusal is never an
        outcome."""
        k = lambda s, t, o: (RUN, BLK, s, t, o)
        used = V.Counter({("session", "s1"): 2, ("task", "t1"): 1, ("task", "t2"): 1})
        self.assertEqual(V._v35_identifier_use(used, {k("s1", "t1", "o1"): 0, k("s1", "t2", "o2"): 0},
                                               V.FORMAT_V35)[("session", "s1")], 1)
        used = V.Counter({("session", "s1"): 2, ("task", "t1"): 2})
        out = V._v35_identifier_use(used, {k("s1", "t1", "o1"): 0, k("s1", "t1", "o2"): 0}, V.FORMAT_V35)
        self.assertEqual((out[("session", "s1")], out[("task", "t1")]), (2, 2))
        for share, pattern in ((("operation",), r"operation '[0-9a-f]{32}' is not unique in the run"),
                               (("session", "operation"), r"operation '[0-9a-f]{32}' is not unique in the run"),
                               (("session", "task"), r"digest of part 1 repeats another part")):
            with self.subTest(share=share):
                j, loop, a = build35(share=share)
                with self.assertRaisesRegex(V.M.JoinError, pattern):
                    V.evaluate_journals_v35(j, loop, a)

    def test_low_load_forecast(self):
        """Load forecast 300 permille (below the threshold 500): direct_rule and phase_rule give no_change, also with
        the phase estimate 'active'; a switch at low load is a decision_rule failure.  The expected actions are
        literal, not computed by the rule function."""
        for policy, phase, action, kinds in (("direct_rule", None, "no_change", []),
                                             ("direct_rule", None, "switch_variant", ["decision_rule"]),
                                             ("phase_rule", "active", "no_change", []),
                                             ("phase_rule", "quiet", "no_change", []),
                                             ("phase_rule", "active", "switch_variant", ["decision_rule"]),
                                             ("control_no_change", None, "no_change", [])):
            with self.subTest(policy=policy, phase=phase, action=action):
                res = ev35(build35(policy=policy, phase=phase, action=action, load=300))
                self.assertEqual(fkinds(res), kinds)
                b = lblock(res)
                self.assertEqual((b["load_forecast"]["value_permille"], b["action"]), (300, action))
                self.assertEqual(b["chain"], "complete" if not kinds else "failed")
        # the load dependence of phase_rule: the same phase 'active' at 800 permille switches, at 300 it does not
        self.assertEqual(lblock(ev35(build35(policy="phase_rule", phase="active", action="switch_variant",
                                             load=800)))["chain"], "complete")
        for load, action in ((499, "no_change"), (500, "switch_variant")):
            with self.subTest(load=load):
                self.assertEqual(fkinds(ev35(build35(policy="direct_rule", action=action, load=load))), [])

    def test_registrar_row_carries_goal_and_reconciliation(self):
        """R2 of the stored run: 'agree' compares with the recipient reading, which is not confirmed."""
        res = ev35(build35(cover_conf=False))
        row = res["registrar"]["rows"][0]
        self.assertEqual((row["agreement"], row["recipient_outcome"], row["additional_goal"],
                          row["additional_reconciliation"]), ("agree", "not_delivered", "unknown", "incomplete"))


def can_bind():
    try:
        with socket.socket() as s:
            s.bind((SC.LOCAL_HOST, 0))
        return True
    except OSError:
        return False


class StoredV35(unittest.TestCase):
    def setUp(self):
        self.d = RUN_DIR / "controls-3500"
        if not (self.d / "evaluation.json").is_file():
            self.fail("stored run controls_run_v35/controls-3500 is missing")

    def test_evaluation_reproduced_byte_for_byte(self):
        self.assertEqual(V.M.dumps(V.evaluate_dir(self.d)).encode("utf-8"), (self.d / "evaluation.json").read_bytes())

    def test_expectations_recomputed(self):
        ev = json.loads((self.d / "evaluation.json").read_text(encoding="utf-8"))
        exp_raw = (self.d / "expected.json").read_bytes()
        self.assertEqual(exp_raw, (STAND / "expected_v35.json").read_bytes())
        stored = json.loads((self.d / "expectations.json").read_text(encoding="utf-8"))
        self.assertEqual(stored["expected_sha256"], hashlib.sha256(exp_raw).hexdigest())
        rs = next(r for r in V.M.load_dir(self.d)[0]["coordinator.jsonl"] if r["event"] == "run_start")
        self.assertEqual(rs["expectations_sha256"], stored["expected_sha256"])
        checks = json.loads(json.dumps(RC35.check_expectations(ev, json.loads(exp_raw))))
        self.assertEqual(checks, stored["checks"])

    def test_v34_programs_unchanged_by_the_run(self):
        self.assertEqual(E.FORMATS, ("stand-v3.1", "stand-v3.2", "stand-v3.3", "stand-v3.4"))
        self.assertEqual(SC.FORMAT, "stand-v3.4")


@unittest.skipUnless(can_bind(), "127.0.0.1 cannot be bound: processes not started (a skip is not a pass)")
class ProcessesV35(unittest.TestCase):
    def test_two_blocks_live(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "run"
            r = subprocess.run(T.PY + [str(STAND / "run_controls_v35.py"), str(out), "--only", "P3,D1"],
                               cwd=str(STAND), capture_output=True, text=True, encoding="utf-8", timeout=300)
            ev = json.loads((out / "evaluation.json").read_text(encoding="utf-8"))
            loop = {b["control"]: b for b in ev["loop"]["blocks"]}
            self.assertEqual((loop["P3"]["action"], loop["P3"]["chain"], loop["P3"]["action_deadline"]["state"]),
                             ("no_change", "complete", "held"))
            self.assertEqual((loop["D1"]["action"], loop["D1"]["action_deadline"]["state"]),
                             ("switch_variant", "violated"))
            self.assertTrue(ev["integrity"]["accepted"])
            self.assertEqual(ev["journal_format"], "stand-v3.5")
            for p in (out / "journals").glob("*.jsonl"):
                self.assertEqual(json.loads(p.read_text(encoding="utf-8").split("\n", 1)[0])["journal_format"],
                                 "stand-v3.5", p.name)
            self.assertEqual(sorted(x.name.split("-")[0] for x in (out / "loop").glob("*.jsonl")),
                             ["controller", "executor", "forecaster", "guarded", "registrar"])
            exp = json.loads((out / "expectations.json").read_text(encoding="utf-8"))
            fails = [c for c in exp["checks"] if not c["ok"]]
            # with --only, the two run-level checks of the full plan (loop failures of B1 and R1, hence integrity of
            # 3.5 not accepted) are not reproduced; every block check is
            self.assertEqual([c["check"] for c in fails], ["loop failures (control, kind)",
                                                           "integrity of version 3.5 accepted"], r.stdout[-3000:])
            self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    unittest.main()
