"""stand/ format stand-v3.8, stage 2, part 1 of pilot 76 (PILOT76.md, ред. 4; Codex message 78): the forecaster, the
reference of the checker, the controller with the shadow decisions, the generator of the plan, the coordinator of the
triples with its block files of schema stand-block/2 (rule prefix-variant1-74, loader and its SHA-256).

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_stand_v38b -v

Forecast38b, Reference38b, Plan38b and IssueRule38b start no process (IssueRule38b reads the stored run
controls_v37_run/binding-3500 and the files of final75/blocks_v2, never writes).  Controller38b runs the controller in
this process against stand-ins served by stand_common_v3.serve in this process (127.0.0.1).  LiveTriple38b runs the
coordinator as a separate process on one triple of a synthetic plan (3 blocks, small rates) in a temporary directory;
every process it starts ends, and a skip (127.0.0.1 cannot be bound) is not a pass.  The seeds of the tests are not
the declared seeds of the pilot; no trial or main run of the pilot is started.
Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт.
"""
import contextlib
import hashlib
import io
import itertools
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
TESTS = Path(__file__).resolve().parent
STAND = TESTS.parent / "stand"
PILOT = TESTS.parent / "pilot76"
for p in (STAND, STAND / "final73", STAND / "final74", STAND / "final75", TESTS):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import adapter_v38 as AD  # noqa: E402
import base_v38 as B38  # noqa: E402
import controller_v38 as CT  # noqa: E402
import coordinator_v38 as CO  # noqa: E402
import evaluate_v3 as E  # noqa: E402
import executor_v38 as EX  # noqa: E402
import forecaster_v38 as FC  # noqa: E402
import loop_v35 as LP  # noqa: E402
import plan_v38 as PL  # noqa: E402
import recipient_v38 as RV  # noqa: E402
import reference_v38 as REF  # noqa: E402
import segments75 as S75  # noqa: E402
import sidecheck_v38 as SC38  # noqa: E402
import stand_common_v3 as SC  # noqa: E402
import test_stand_v38 as T1  # noqa: E402  (helpers only: records, one, key5, send, Format38)

MODE = T1.MODE
PY = T1.PY
ENV = T1.ENV
TEST_SEEDS = (7, 11, 424242)                 # never the declared seeds of the pilot
RULE = {"name": "count_sqrt", "z_tenths": 20, "min_half_width_accepts": 2}
NEW_FILES = ("base_v38.py", "as_v38.py", "forecaster_v38.py", "reference_v38.py", "controller_v38.py",
             "coordinator_v38.py", "plan_v38.py", "README_v38.md")
# words the texts of the stand do not use, written in two halves so that this file does not hold them either
WORDS = tuple(a + b for a, b in (("ора", "кул"), ("пле", "чо"), ("пле", "ча"), ("пле", "чи"), ("се", "мья"),
                                 ("се", "мьи"), ("зер", "но"), ("зер", "на"), ("ве", "то"), ("конт", "раст"),
                                 ("компа", "ратор")))


def uid():
    return T1.uid()


def params(**kw):
    p = {"capacity": 40, "rate_low": 2, "rate_high": 25, "z_tenths": 20, "min_half_width": 2, "lead_ms": 300}
    p.update(kw)
    return PL.parameters(p["capacity"], p["rate_low"], p["rate_high"], p["z_tenths"], p["min_half_width"],
                         p["lead_ms"])


def serve(tc, handle):
    """A stand-in served by stand_common_v3.serve in this process; stopped at the clean-up of the test."""
    with contextlib.redirect_stdout(io.StringIO()):
        server = SC.serve((SC.LOCAL_HOST, 0), handle)
    th = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    tc.addCleanup(server.server_close)
    tc.addCleanup(server.shutdown)
    return SC.LOCAL_HOST, server.server_address[1]


def rec(seq, event, tick=None, part=None, payload_bytes=None):
    return {"seq": seq, "event": event, "tick": tick, "part": part, "status": 410 if event == "refusal" else 200,
            "payload_bytes": payload_bytes if event == "part" else None}


# ====================================================================== forecaster

class Forecast38b(unittest.TestCase):
    def test_forecast_and_interval_written_out(self):
        """Values computed by hand: value = round(1000 n / C) (halves up); h = max(M, ceil(Z sqrt(n) / 10));
        interval [max(0, n - h), n + h] accept records, in permille floor/ceil of 1000 x / C."""
        cases = [  # n, C, (Z, M), value, side, (low, high) accepts, (low, high) permille
            (0, 40, (20, 2), 0, "low", (0, 2), (0, 50)),
            (10, 40, (20, 2), 250, "low", (3, 17), (75, 425)),          # sqrt(4000) = 63.2 -> 64 -> 7
            (19, 40, (20, 2), 475, "low", (10, 28), (250, 700)),        # sqrt(7600) = 87.2 -> 88 -> 9
            (20, 40, (20, 2), 500, "high", (11, 29), (275, 725)),       # at the threshold: high
            (42, 40, (20, 2), 1050, "high", (29, 55), (725, 1375)),     # sqrt(16800) = 129.6 -> 130 -> 13
            (1, 16, (0, 0), 63, "low", (1, 1), (62, 63)),               # 62.5 rounded up
            (2, 3, (0, 1), 667, "high", (1, 3), (333, 1000)),           # 666.7
            (100, 100, (25, 0), 1000, "high", (75, 125), (750, 1250)),  # sqrt(62500) = 250 -> 25
            (9, 100, (10, 0), 90, "low", (6, 12), (60, 120)),           # sqrt(900) = 30 -> 3
            (101, 1000, (1, 0), 101, "low", (99, 103), (99, 103)),      # sqrt(101) = 10.05 -> 11 -> 2 (not 1)
        ]
        for n, c, (z, m), value, side, acc, perm in cases:
            f = FC.forecast_of(n, c, {"name": "count_sqrt", "z_tenths": z, "min_half_width_accepts": m})
            got = (f["value_permille"], f["side"], (f["interval_low_accepts"], f["interval_high_accepts"]),
                   (f["interval_low_permille"], f["interval_high_permille"]))
            self.assertEqual(got, (value, side, acc, perm), (n, c, z, m))
            self.assertEqual((f["point_accepts"], f["horizon_ms"], f["threshold_permille"]), (n, 1000, 500))
        f = FC.forecast_of(42, 40, RULE)
        self.assertEqual([FC.coverage_of(f, a) for a in (28, 29, 55, 56, None)],
                         ["not_covered", "covered", "covered", "not_covered", "unknown"])
        self.assertEqual((FC.error_accepts(f, 45), FC.error_accepts(f, None)), (-3, None))
        for bad in ({"name": "count_sqrt", "z_tenths": -1, "min_half_width_accepts": 0},
                    {"name": "other", "z_tenths": 1, "min_half_width_accepts": 0},
                    {"name": "count_sqrt", "z_tenths": True, "min_half_width_accepts": 0},
                    {"name": "count_sqrt", "z_tenths": 1}):
            self.assertIsNotNone(FC.check_rule(bad), bad)
            with self.assertRaises(ValueError):
                FC.forecast_of(5, 40, bad)
        for bad_c in (0, -3, True, 2.5):
            with self.assertRaises(ValueError):
                FC.forecast_of(5, bad_c, RULE)
        with self.assertRaises(ValueError):
            FC.forecast_of(-1, 40, RULE)


class ForecasterProcess38b(T1.Format38, unittest.TestCase):
    """The forecaster in this process against a stand-in of the delivery service."""

    def setUp(self):
        super().setUp()
        self.count = {"accepts": 12, "status": "ok"}
        self.seen = []

        def service(msg, raw, server):
            self.seen.append(msg)
            return {"status": self.count["status"], "clock_id": "service-0000000000aa", "run_id": msg["run_id"],
                    "block": msg["block"], "count_id": msg["count_id"], "count_seq": 17,
                    "accepts": self.count["accepts"], "window_ns": 1_000_000_000, "request_perf_ns": 123_456}

        addr = serve(self, service)
        self.j = SC.Journal(self.dir / "forecaster-000000000001.jsonl", "forecaster", MODE,
                            host_label=SC.LOOPBACK_LABEL, capacity_accepts=40, interval_rule=RULE,
                            threshold_permille=500, horizon_ms=1000, count_window_ns=1_000_000_000)
        self.addCleanup(self.j.finish)
        self.fc = FC.Forecaster(self.j, addr, 40, RULE, SC.LOOPBACK_LABEL)
        self.run_id, self.blk = uid(), uid()

    def test_the_forecast_is_recorded_as_computed(self):
        """The forecaster gets run_id and block only (no target side): a count of 12 gives 300 permille, side low,
        whatever side the plan intends for the block; it is recorded and passed on as computed."""
        self.assertEqual(FC.FORECAST_KEYS, {"type", "run_id", "block"})
        r = T1.send(self.fc, FC.make_forecast(self.run_id, self.blk))
        want = FC.forecast_of(12, 40, RULE)
        self.assertEqual((r["status"], r["value_permille"], r["side"]), ("ok", 300, "low"))
        self.assertEqual({k: r[k] for k in want}, want)
        self.assertEqual(self.seen, [{"type": "count", "run_id": self.run_id, "block": self.blk,
                                      "count_id": r["count_id"]}])
        recs = T1.records(self.j.path)
        lf = next(x for x in recs if x["event"] == "load_forecast")
        self.assertEqual({k: lf[k] for k in want}, want)
        self.assertEqual((lf["count_id"], lf["count_seq"], lf["service_clock_id"], lf["accepts"], lf["window_ns"]),
                         (r["count_id"], 17, "service-0000000000aa", 12, 1_000_000_000))
        self.assertEqual([x for x in recs if E.schema_problem(x, AD.LOOP_SCHEMA_V38)], [])

    def test_no_valid_count_and_malformed_messages(self):
        self.count["status"] = 503
        r = T1.send(self.fc, FC.make_forecast(self.run_id, self.blk))
        self.assertEqual(r["status"], 502)
        for msg, why in (({"type": "forecast", "run_id": self.run_id}, "forecast keys"),
                         ({"type": "forecast", "run_id": "x", "block": self.blk}, "identifier is not 32 lowercase hex"),
                         ({"type": "count"}, "message type")):
            self.assertEqual(T1.send(self.fc, msg)["error"], why)
        recs = T1.records(self.j.path)
        self.assertEqual([x["event"] for x in recs[1:]], ["forecast_failed", "reject", "reject", "reject"])
        self.assertFalse(any(x["event"] == "load_forecast" for x in recs))
        self.assertEqual([x for x in recs if E.schema_problem(x, AD.LOOP_SCHEMA_V38)], [])


# ====================================================================== reference

class Reference38b(unittest.TestCase):
    def test_reference_on_every_combination_of_the_snapshot(self):
        """active iff a probe and fewer than three accepted parts (distinct part numbers); refusals and renewals do
        not count as parts; a repeated part counts once."""
        for probes, parts, refusals, renewals in itertools.product((0, 1, 3), ((), (1,), (1, 2), (1, 2, 3), (1, 1, 2),
                                                                             (2, 2, 3), (1, 2, 3, 3)), (0, 1), (0, 1)):
            records, seq = [rec(1, "open")], 2
            for n in range(probes):
                records.append(rec(seq, "probe", part=1 + n % 3))
                seq += 1
            for p in parts:
                records.append(rec(seq, "part", tick=seq, part=p, payload_bytes=343))
                seq += 1
            for _ in range(refusals):
                records.append(rec(seq, "refusal", tick=seq, part=3))
                seq += 1
            for _ in range(renewals):
                records.append(rec(seq, "renewal", tick=seq))
                seq += 1
            want = "active" if probes > 0 and len(set(parts)) < 3 else "quiet"
            self.assertEqual(REF.label_of(records), want, (probes, parts, refusals, renewals))
            x = REF.explain(records)
            self.assertEqual((x["probes"], x["parts_accepted"], x["part_records"]), (probes, len(set(parts)),
                                                                                     len(parts)))
        # the snapshots of the pilot at the decision (PILOT76.md, sec. 3)
        a = [rec(1, "open"), rec(5, "part", 2, 1, 343), rec(7, "part", 6, 2, 343)]
        b_running = [rec(2, "open"), rec(3, "probe", part=1), rec(4, "probe", part=2), rec(6, "probe", part=3),
                     rec(8, "part", 2, 1, 343), rec(9, "part", 6, 2, 343)]
        b_completed = b_running[:-1] + [rec(9, "part", 3, 2, 343), rec(10, "part", 5, 3, 343)]
        self.assertEqual([REF.label_of(x) for x in (a, b_running, b_completed)], ["quiet", "active", "quiet"])
        self.assertEqual({t: REF.planned_reference(t) for t in ("A", "B_running", "B_completed")},
                         {"A": "quiet", "B_running": "active", "B_completed": "quiet"})
        pkg = {"tasks": [{"key": "k1", "records": a}, {"key": "k2", "records": b_running}]}
        self.assertEqual(REF.labels_of_package(pkg), {"k1": "quiet", "k2": "active"})


# ====================================================================== controller

class Controller38b(T1.Format38, unittest.TestCase):
    """The controller in this process; the recipient, the forecaster and the executor are stand-ins."""

    def setUp(self):
        super().setUp()
        self.run_id, self.blk, sess = uid(), uid(), uid()
        self.ids = {"A": T1.task_ids(self.run_id, self.blk, sess), "B": T1.task_ids(self.run_id, self.blk, sess)}
        self.keys = {"A": uid(), "B": uid()}
        self.value = 800
        self.applies, self.checks = [], []
        ra = serve(self, self.recipient)
        fa = serve(self, self.forecaster)
        ea = serve(self, self.executor)
        self.addrs = {"recipient": ra, "forecaster": fa, "executor": ea}

    def controller(self, stage):
        j = SC.Journal(self.dir / f"controller-00000000000{stage}.jsonl", "controller", MODE,
                       host_label=SC.LOOPBACK_LABEL, decide_program=EX.DECIDE_PROGRAM,
                       decide_sha256=EX.decide_program_sha256(), stage=stage)
        self.addCleanup(j.finish)
        return CT.Controller(j, self.addrs, stage, SC.LOOPBACK_LABEL)

    def recipient(self, msg, raw, server):
        tasks = []
        for s, recs in (("A", [rec(3, "open"), rec(8, "part", 2, 1, 343), rec(12, "part", 6, 2, 343)]),
                        ("B", [rec(4, "open"), rec(5, "probe", part=1), rec(6, "probe", part=2),
                               rec(7, "probe", part=3), rec(9, "part", 2, 1, 343), rec(13, "part", 6, 2, 343)])):
            tasks.append({**{f: self.ids[s][f] for f in ("session", "task", "operation")}, "records": recs})
        return {"status": 200, "run_id": msg["run_id"], "block": msg["block"], "observe_id": msg["observe_id"],
                "clock_id": "recipient-0000000000bb", "observe_seq": 14, "tasks": tasks,
                "snapshot_sha256": RV.snapshot_sha256(tasks)}

    def forecaster(self, msg, raw, server):
        return {"status": "ok", "clock_id": "forecaster-0000000000cc", "forecast_id": uid(),
                "value_permille": self.value, "interval_low_permille": self.value - 100,
                "interval_high_permille": self.value + 100, "horizon_ms": 1000, "window_ns": 1_000_000_000,
                "service_clock_id": "service-0000000000dd", "count_id": uid()}

    def executor(self, msg, raw, server):
        """When the apply line arrives, the controller journal must already hold the decision with every shadow
        decision and the decision_sent naming the SHA-256 of this very line."""
        recs = T1.records(self.ctrl.j.path)
        dec = [x for x in recs if x["event"] == "decision" and x["decision_id"] == msg["decision_id"]]
        sent = [x for x in recs if x["event"] == "decision_sent" and x["decision_id"] == msg["decision_id"]]
        self.checks.append(len(dec) == 1 and len(sent) == 1 and dec[0]["seq"] < sent[0]["seq"]
                           and sent[0]["message_sha256"] == SC.sha256_text(raw)
                           and [s["mode"] for s in dec[0]["shadow"]] == list(CT.STAGE_MODES[dec[0]["stage"]]))
        self.applies.append(msg)
        return {"status": "ok", "clock_id": "executor-0000000000ee", "decision_id": msg["decision_id"],
                "apply_seq": 2, "results": [{"key": t["key"], "action": "x"} for t in msg["tasks"]]}

    def decide(self, policy, stage=1, execute=True, order=("B", "A"), reference=None):
        ref = {self.keys["A"]: "quiet", self.keys["B"]: "active"} if reference is None else reference
        return {"type": "decide", "run_id": self.run_id, "block": self.blk, "policy": policy, "stage": stage,
                "execute": execute, "tasks": [{"key": self.keys[s], **{f: self.ids[s][f] for f in
                                                                       ("session", "task", "operation")}}
                                              for s in order], "diagnostic_reference": ref if stage == 1 else None}

    def journal(self):
        return T1.records(self.ctrl.j.path)

    def test_shadow_decisions_are_written_before_execution(self):
        """Stage 1, mode P executed: the shadow decisions of K, P and D per task are in the decision record before
        decision_sent and before the executor reads the apply line.  Expected actions written out (threshold 500)."""
        self.ctrl = self.controller(1)
        r = T1.send(self.ctrl, self.decide("direct_rule"))
        self.assertEqual((r["status"], r["executed"], r["ack_status"]), ("ok", True, "ok"))
        self.assertEqual(self.checks, [True])
        recs = self.journal()
        self.assertEqual([x["event"] for x in recs[1:]], ["decide_received", "observe_received", "forecast_received",
                                                         "decision", "decision_sent", "action_ack"])
        dec = next(x for x in recs if x["event"] == "decision")
        ka, kb = self.keys["A"], self.keys["B"]
        want = {"K": {ka: "no_change", kb: "no_change"}, "P": {ka: "switch_variant", kb: "switch_variant"},
                "D": {ka: "no_change", kb: "switch_variant"}}
        self.assertEqual({s["mode"]: {a["key"]: a["action"] for a in s["actions"]} for s in dec["shadow"]}, want)
        self.assertEqual({s["mode"]: {a["key"]: a["phase"] for a in s["actions"]} for s in dec["shadow"]},
                         {"K": {ka: None, kb: None}, "P": {ka: None, kb: None}, "D": {ka: "quiet", kb: "active"}})
        self.assertEqual((dec["pilot_mode"], dec["assigned"]), ("P", dec["shadow"][1]["actions"]))
        self.assertEqual(dec["diagnostic_reference"], {ka: "quiet", kb: "active"})
        # the package: keys and the prefix of the records in the declared order; no identifier, side or reference
        pkg = dec["package"]
        self.assertEqual([t["key"] for t in pkg["tasks"]], [kb, ka])
        self.assertEqual(dec["package_sha256"], SC38.package_sha256(pkg))
        text = json.dumps(pkg)
        for s in ("A", "B"):
            for f in ("session", "task", "operation"):
                self.assertNotIn(self.ids[s][f], text)
        for word in ("reference", "quiet", "active", "regular", "additional", "template", "side"):
            self.assertNotIn(word, text)
        self.assertEqual(pkg["forecast"]["value_permille"], 800)
        # the executor got the policy of P, the value and no phase (P reads none)
        self.assertEqual([(m["policy"], m["load_permille"], [t["phase"] for t in m["tasks"]]) for m in self.applies],
                         [("direct_rule", 800, [None, None])])
        self.assertEqual([x for x in recs if E.schema_problem(x, AD.LOOP_SCHEMA_V38)], [])

    def test_mode_d_gets_the_reference_of_its_task_only(self):
        self.ctrl = self.controller(1)
        r = T1.send(self.ctrl, self.decide("reference_phase", order=("A", "B")))
        self.assertEqual(r["actions"], [{"key": self.keys["A"], "action": "no_change"},
                                        {"key": self.keys["B"], "action": "switch_variant"}])
        self.assertEqual([[t["phase"] for t in m["tasks"]] for m in self.applies], [["quiet", "active"]])
        self.value = 499                                            # below the threshold nothing changes
        r = T1.send(self.ctrl, self.decide("reference_phase", order=("A", "B")))
        self.assertEqual([a["action"] for a in r["actions"]], ["no_change", "no_change"])
        self.assertEqual(self.checks, [True, True])

    def test_trial_mode_does_not_execute(self):
        self.ctrl = self.controller(1)
        r = T1.send(self.ctrl, self.decide("direct_rule", execute=False))
        self.assertEqual((r["status"], r["executed"], r["ack_status"]), ("ok", False, None))
        self.assertEqual([a["action"] for a in r["actions"]], ["switch_variant", "switch_variant"])
        self.assertEqual(self.applies, [])
        recs = self.journal()
        self.assertEqual([x["event"] for x in recs[1:]], ["decide_received", "observe_received", "forecast_received",
                                                         "decision", "not_executed"])
        self.assertEqual(next(x for x in recs if x["event"] == "not_executed")["reason"], "trial")
        self.assertEqual(next(x for x in recs if x["event"] == "decision")["execute"], False)

    def test_stage_2_without_the_estimator(self):
        """Stage 2: K, P and F; a controller without a bridge to the estimator (a test run): every label is null ('нет')
        with the reason estimator_not_configured and F gives no_change; a diagnostic reference is refused in stage 2
        (the bridge: tests/test_stand_v38d.py)."""
        self.ctrl = self.controller(2)
        r = T1.send(self.ctrl, self.decide("phase_rule", stage=2))
        self.assertEqual([a["action"] for a in r["actions"]], ["no_change", "no_change"])
        dec = next(x for x in self.journal() if x["event"] == "decision")
        self.assertEqual([s["mode"] for s in dec["shadow"]], ["K", "P", "F"])
        self.assertEqual([[a["action"] for a in s["actions"]] for s in dec["shadow"]],
                         [["no_change"] * 2, ["switch_variant"] * 2, ["no_change"] * 2])
        self.assertEqual({t["label"]["value"] for t in dec["package"]["tasks"]}, {None})
        self.assertTrue(all(t["label"]["reason"] == CT.ESTIMATOR_ABSENT for t in dec["package"]["tasks"]))
        self.assertIsNone(dec["diagnostic_reference"])
        bad = self.decide("phase_rule", stage=2)
        bad["diagnostic_reference"] = {self.keys["A"]: "quiet", self.keys["B"]: "active"}
        self.assertEqual(T1.send(self.ctrl, bad)["error"], "diagnostic_reference")
        self.assertEqual(T1.send(self.ctrl, self.decide("reference_phase", stage=2))["error"],
                         "policy of another stage")

    def test_malformed_and_refused_decisions(self):
        self.ctrl = self.controller(1)
        good = self.decide("direct_rule")
        cases = [({k: v for k, v in good.items() if k != "execute"}, "decide keys"),
                 ({**good, "stage": 2}, "stage"),
                 ({**good, "policy": "phase_rule"}, "policy of another stage"),
                 ({**good, "execute": 1}, "execute"),
                 ({**good, "tasks": good["tasks"] * 2}, "tasks: one or two"),
                 ({**good, "tasks": [good["tasks"][0]] * 2}, "task repeated"),
                 ({**good, "diagnostic_reference": {self.keys["A"]: "quiet"}}, "diagnostic_reference"),
                 ({**good, "diagnostic_reference": {self.keys["A"]: "quiet", self.keys["B"]: "busy"}},
                  "diagnostic_reference")]
        for msg, why in cases:
            self.assertEqual(T1.send(self.ctrl, msg)["error"], why, why)
        self.value = None                                           # the forecaster's reply is not valid
        r = T1.send(self.ctrl, good)
        self.assertEqual((r["status"], r["error"].split(":")[0]), (502, "forecast"))
        recs = self.journal()
        self.assertEqual([x["reason"] for x in recs if x["event"] == "reject"], [w for _, w in cases])
        self.assertEqual([x["step"] for x in recs if x["event"] == "decide_refused"], ["forecast"])
        self.assertFalse(any(x["event"] == "decision" for x in recs))
        self.assertEqual(self.applies, [])


class CoordinatorUnit38b(T1.Format38, unittest.TestCase):
    """The closed table and the decide message of the coordinator, without processes."""

    def coordinator(self, run_kind, stage=1):
        plan = synthetic_plan(stage=stage)
        raw = PL.dumps(plan).encode("utf-8")
        out = self.dir / f"{run_kind}-{stage}"
        for d in ("", "journals", "loop", "background"):
            (out / d).mkdir(exist_ok=True)
        co = CO.Coordinator38(out, plan, raw, plan["triples"][0], run_kind)
        self.addCleanup(co.j.close)
        return co

    def test_trial_runs_record_and_never_execute(self):
        co = self.coordinator("trial")
        blocks = co.build()
        co.declare(blocks)
        self.assertFalse(co.execute)
        msgs = [co.decide_message(pb) for pb in blocks]
        self.assertEqual({m["execute"] for m in msgs}, {False})
        recs = T1.records(co.j.path)
        self.assertEqual((recs[1]["event"], recs[1]["run_kind"], recs[1]["execute"]), ("run_start", "trial", False))
        self.assertTrue(self.coordinator("main").execute)
        self.assertTrue(self.coordinator("test").execute)

    def test_the_decide_message_carries_keys_and_the_planned_reference_only(self):
        co = self.coordinator("test")
        blocks = co.build()
        co.declare(blocks)
        recs = T1.records(co.j.path)
        self.assertEqual([x for x in recs if E.schema_problem(x, B38.M.SCHEMA_V38)], [])
        decl = {x["key"]: x for x in recs if x["event"] == "declare"}
        for pb in blocks:
            m = co.decide_message(pb)
            self.assertEqual(set(m), CT.DECIDE_KEYS)
            self.assertIsNone(CT.check_decide(m, 1))
            self.assertEqual([decl[t["key"]]["side"] for t in m["tasks"]], pb["package_order"])
            self.assertEqual({decl[k]["template"]: v for k, v in m["diagnostic_reference"].items()},
                             {"A": "quiet", "B_running": "active"})
            text = json.dumps(m)
            for word in ("regular", "additional", "template", "B_running", "cell", "target"):
                self.assertNotIn(word, text)
            self.assertEqual(m["policy"], pb["plan_block"]["policy"])
        co2 = self.coordinator("test", stage=2)
        m2 = co2.decide_message(co2.build()[0])
        self.assertIsNone(m2["diagnostic_reference"])
        self.assertIsNone(CT.check_decide(m2, 2))


# ====================================================================== plan

class Plan38b(unittest.TestCase):
    def test_balance_and_the_mapping_of_the_orders(self):
        """Per cell: every order of the modes once with each opening order; each combination of opening order and
        package order 3 times; each mode 4 times at each position; 48 triples of 3 blocks in triple order."""
        for seed, stage in itertools.product(TEST_SEEDS, (1, 2)):
            plan = PL.generate(seed, stage, params())
            self.assertTrue(plan["balance"]["balanced"], (seed, stage))
            self.assertEqual((len(plan["triples"]), len(plan["blocks"])), (48, 144))
            modes = PL.STAGE_MODES[stage]
            self.assertEqual(plan["modes"], list(modes))
            orders = {"".join(p) for p in itertools.permutations(modes)}
            for cell, b_state, rate in PL.CELLS:
                ts = [t for t in plan["triples"] if t["cell"] == cell]
                self.assertEqual(len(ts), 12)
                self.assertTrue(all((t["b_state"], t["rate"]) == (b_state, rate) for t in ts))
                for oo in ("AB", "BA"):
                    got = sorted("".join(t["mode_order"]) for t in ts if "".join(t["open_order"]) == oo)
                    self.assertEqual(got, sorted(orders), (seed, stage, cell, oo))
                self.assertEqual(Counter(("".join(t["open_order"]), "".join(t["package_order"])) for t in ts),
                                 {(a, b): 3 for a in ("AB", "BA") for b in ("AB", "BA")})
                self.assertEqual(Counter((m, i) for t in ts for i, m in enumerate(t["mode_order"], 1)),
                                 {(m, i): 4 for m in modes for i in (1, 2, 3)})
            for t in plan["triples"]:
                bs = [b for b in plan["blocks"] if b["triple"] == t["triple"]]
                self.assertEqual([b["mode"] for b in bs], t["mode_order"])
                self.assertEqual([b["position"] for b in bs], [1, 2, 3])
                self.assertTrue(all((b["cell"], b["policy"]) == (t["cell"], PL.MODE_POLICY[b["mode"]]) for b in bs))
            self.assertEqual([b["order"] for b in plan["blocks"]], list(range(1, 145)))
            self.assertEqual([b["triple"] for b in plan["blocks"]], [n for n in range(1, 49) for _ in range(3)])
        # a broken plan is found by balance(): one triple gets the order of the modes of another triple of its cell
        # and opening order (the reverse of a permutation of three modes is another one of the six)
        plan = PL.generate(7, 1, params())
        plan["triples"][0]["mode_order"] = plan["triples"][0]["mode_order"][::-1]
        self.assertFalse(PL.balance(plan)["balanced"])
        self.assertTrue(PL.balance(PL.generate(7, 1, params()))["balanced"])

    def test_the_plan_is_deterministic(self):
        a = PL.dumps(PL.generate(7, 1, params()))
        self.assertEqual(a, PL.dumps(PL.generate(7, 1, params())))
        self.assertNotEqual(a, PL.dumps(PL.generate(8, 1, params())))
        self.assertNotEqual(a, PL.dumps(PL.generate(7, 2, params())))
        self.assertNotEqual(a, PL.dumps(PL.generate(7, 1, params(capacity=41))))
        plan = json.loads(a)
        self.assertEqual(plan["generator"]["sha256"], hashlib.sha256((STAND / "plan_v38.py").read_bytes()).hexdigest())
        self.assertEqual(plan["generator"]["python"], ".".join(map(str, sys.version_info[:3])))
        self.assertEqual((plan["seed"], plan["stage"], plan["declared_seed"]), (7, 1, False))
        self.assertEqual(plan["parameters"]["background_duration_ms"], 300 + 800 + 1000 + 700)
        # two separate processes write the same bytes; the .sha256 file names their digest
        with tempfile.TemporaryDirectory() as d:
            args = ["--seed", "11", "--stage", "2", "--capacity", "40", "--rate-low", "2", "--rate-high", "25",
                    "--z-tenths", "20", "--min-half-width", "2", "--lead-ms", "300"]
            outs = []
            for name in ("p1.json", "p2.json"):
                r = subprocess.run(PY + [str(STAND / "plan_v38.py"), *args, "--out", str(Path(d) / name)],
                                   capture_output=True, env=ENV, timeout=120, cwd=d)
                self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
                outs.append(json.loads(r.stdout.decode("utf-8")))
                data = (Path(d) / name).read_bytes()
                self.assertEqual((Path(d) / (name + ".sha256")).read_text(encoding="utf-8"),
                                 f"{hashlib.sha256(data).hexdigest()}  {name}\n")
            self.assertEqual((Path(d) / "p1.json").read_bytes(), (Path(d) / "p2.json").read_bytes())
            self.assertEqual(outs[0]["sha256"], outs[1]["sha256"])
            self.assertEqual((Path(d) / "p1.json").read_bytes(),
                             PL.dumps(PL.generate(11, 2, params())).encode("utf-8"))
            r = subprocess.run(PY + [str(STAND / "plan_v38.py"), *args, "--out", str(Path(d) / "p1.json")],
                               capture_output=True, env=ENV, timeout=120, cwd=d)
            self.assertNotEqual(r.returncode, 0)                    # an existing plan is never overwritten
            self.assertEqual(sorted(p.name for p in Path(d).iterdir()),
                             ["p1.json", "p1.json.sha256", "p2.json", "p2.json.sha256"])

    def test_declared_seeds_are_refused_before_message_34(self):
        """The guard, with a stand-in number in place of the declared seed (the tests never use the declared one): one
        seed for both stages, refused for either stage before message 34, accepted for both after it, and the plan of
        stage 2 is the plan of stage 1 with Ф in place of Д."""
        self.assertFalse(hasattr(PL, "DECLARED_SEEDS"))
        with tempfile.TemporaryDirectory() as d, mock.patch.object(PL, "DECLARED_SEED", 101):
            base = ["--capacity", "40", "--rate-low", "2", "--rate-high", "25", "--z-tenths", "20",
                    "--min-half-width", "2", "--lead-ms", "300"]
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                for stage in ("1", "2"):
                    self.assertEqual(PL.main(["--seed", "101", "--stage", stage, *base,
                                              "--out", str(Path(d) / f"a{stage}.json")]), 2)
            self.assertEqual(list(Path(d).iterdir()), [])
            with contextlib.redirect_stdout(io.StringIO()):
                for stage in ("1", "2"):
                    self.assertEqual(PL.main(["--seed", "101", "--stage", stage, *base,
                                              "--out", str(Path(d) / f"c{stage}.json"), "--message34-published"]), 0)
            plans = [json.loads((Path(d) / f"c{s}.json").read_text(encoding="utf-8")) for s in ("1", "2")]
            self.assertEqual([p["declared_seed"] for p in plans], [True, True])
            self.assertTrue(PL.same_plan_with_f_for_d(*plans))
        with self.assertRaises(ValueError):
            params(rate_low=25, rate_high=25)


# ====================================================================== the rule of the issued row

class IssueRule38b(unittest.TestCase):
    """block_file_v2 on the stored run controls_v37_run/binding-3500 (journal format stand-v3.6, loader
    evaluate_v36.load_base): the row issued is the row of prefix-variant1-74 of segments75 on the same received
    segments, the row of prefix-3.4 is kept apart, and a later block never changes it."""

    RUN = STAND / "controls_v37_run" / "binding-3500"

    def setUp(self):
        if not self.RUN.is_dir():
            self.skipTest("stored run controls_v37_run/binding-3500 absent (a skip is not a pass)")
        self.files = E.read_blocks(self.RUN)
        self.loader = ("evaluate_v36.load_base", hashlib.sha256((STAND / "evaluate_v36.py").read_bytes()).hexdigest())

    def doc(self, files, k):
        issued = json.loads(self.files[f"blocks/block-{k:03d}.json"].decode("utf-8"))
        core = {f: issued[f] for f in ("coordinator", "sources", "unconfirmed", "keys")}
        meta = {"run_id": issued["run_id"], "control": issued["control"], "stand_version": "stand-v3.7",
                "evidence_kind": issued["evidence_kind"], "placement": None}
        return issued, CO.block_file_v2(files, k, issued["block"], core, S75.M36, self.loader, meta)

    def test_the_row_of_prefix_variant1_74_is_issued(self):
        v2dir = STAND / "final75" / "blocks_v2" / "controls_v37_run__binding-3500"
        disputed = {}
        for k in S75.block_file_orders(self.files):
            issued, doc = self.doc(self.files, k)
            fx = S75.Fix(S75.M36, S75.assemble(self.files, k)["parsed"])
            rr = S75.rule_rows(fx, issued["block"])
            self.assertEqual((doc["schema"], doc["rule_id"]), ("stand-block/2", "prefix-variant1-74"))
            self.assertEqual(doc["row"], S75.sort_failures(rr[S75.RULE_V1]["row"]), k)
            self.assertEqual(doc["historical_reconciliation"]["rule_id"], "prefix-3.4")
            self.assertEqual(doc["historical_reconciliation"]["row"], S75.sort_failures(rr[S75.RULE_34]["row"]), k)
            self.assertEqual((doc["rule_program"]["program"], doc["rule_program"]["sha256"]),
                             ("evaluate_v3.py", B38.BASE_SHA256))
            self.assertEqual((doc["rule_program"]["loader"], doc["rule_program"]["loader_sha256"]), self.loader)
            self.assertEqual(doc["input_label"], "received_segments")
            # the same inputs and the same row as the assessment of blockfile75 (written by final75, read here)
            stored = json.loads((v2dir / f"block-{k:03d}.json").read_text(encoding="utf-8"))
            self.assertEqual(doc["inputs_sha256"], stored["inputs_sha256"], k)
            self.assertEqual(doc["row_sha256"], stored["assessment_under_new_rule"]["row_sha256"], k)
            self.assertEqual(doc["historical_reconciliation"]["row_sha256"], stored["row_sha256"], k)
            if doc["historical_reconciliation"]["difference_of_rules"]["pair_outcome"] is not None:
                disputed[issued["control"]] = doc["historical_reconciliation"]["difference_of_rules"]["pair_outcome"]
        # the four blocks whose issued pair outcome depends on the rule (FINAL75.md, sec. 9, item 1)
        self.assertEqual(sorted(disputed), ["F8", "F9", "G8", "G9"])

    def test_a_later_block_does_not_change_the_row_of_a_closed_block(self):
        """The row of block 4 with the files of blocks 1..4 only, with all the files of the run, and with the later
        files of another run at the same paths: the same document."""
        k = 4
        keep = {p: x for p, x in self.files.items() if int(p[len("blocks/block-"):len("blocks/block-") + 3]) <= k}
        other = E.read_blocks(STAND / "controls_v36_run" / "staggered-3500")
        later = {p: x for p, x in other.items() if int(p[len("blocks/block-"):len("blocks/block-") + 3]) > k}
        docs = [self.doc(fs, k)[1] for fs in (keep, self.files, {**keep, **later})]
        self.assertEqual({S75.canon_sha(d) for d in docs}, {S75.canon_sha(docs[0])})


# ====================================================================== one triple, live

def synthetic_plan(seed=7, stage=1):
    """One triple of the cell 'B running, high rate' of a generated plan, renumbered as triple 1 (3 blocks): the
    expectations of PILOT76.md, sec. 4 differ between all three modes there."""
    plan = PL.generate(seed, stage, params())
    t = next(x for x in plan["triples"] if x["cell"] == "c2")
    blocks = [dict(b, triple=1, order=i, control=f"T01-{b['mode']}")
              for i, b in enumerate((b for b in plan["blocks"] if b["triple"] == t["triple"]), 1)]
    plan.update(triples=[dict(t, triple=1)], blocks=blocks, synthetic="one triple of the plan of the test seed")
    plan["balance"] = PL.balance(plan)
    return plan


@unittest.skipUnless(T1.LIVE, T1.SKIP_LIVE)
class LiveTriple38b(unittest.TestCase):
    def test_one_triple_of_a_synthetic_plan(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        d = Path(td.name)
        plan = synthetic_plan()
        (d / "plan.json").write_text(PL.dumps(plan), encoding="utf-8", newline="\n")
        r = subprocess.run(PY + [str(STAND / "coordinator_v38.py"), str(d / "ev"), "--plan", str(d / "plan.json"),
                                 "--run-kind", "test"], capture_output=True, env=ENV, timeout=600, cwd=str(d))
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-3000:])
        index = json.loads((d / "ev" / "runs.json").read_text(encoding="utf-8"))
        self.assertEqual(len(index["runs"]), 1)
        run = index["runs"][0]
        self.assertTrue(run["completed"], run["error"])
        # every process of the run ended with code 0: 6 roles and per block the background client and two clients
        self.assertEqual(len(run["children"]), 6 + 3 * 3)
        self.assertEqual({c["returncode"] for c in run["children"]}, {0})
        rd = d / "ev" / "triple-01"
        loaded = AD.load_v38(rd)
        self.assertEqual(AD.problems_v38(loaded), [])
        co = loaded["journals"]["coordinator.jsonl"]
        rec = next(x for n, x in loaded["journals"].items() if n.startswith("recipient"))
        srv = next(x for n, x in loaded["journals"].items() if n.startswith("service"))
        ctrl = next(v["records"] for n, v in loaded["loop"].items() if n.startswith("controller"))
        exe = next(v["records"] for n, v in loaded["loop"].items() if n.startswith("executor"))
        fore = next(v["records"] for n, v in loaded["loop"].items() if n.startswith("forecaster"))
        self.assertEqual(len(loaded["background"]), 3)
        # each background client runs the specification declared for its block (declare_background) and its accept
        # records are the declared background of the base loader, not failures (the rows below have no failure)
        spec = {x["block"]: x["spec_sha256"] for x in co if x["event"] == "declare_background"}
        for v in loaded["background"].values():
            ready = next(x for x in v["records"] if x["event"] == "ready")
            self.assertEqual(spec[ready["block"]], ready["spec_sha256"])
        decl = {x["key"]: x for x in co if x["event"] == "declare"}
        blocks = {x["block"]: x for x in co if x["event"] == "declare_block"}
        mode_of = {b: x["pilot_mode"] for b, x in blocks.items()}
        self.assertEqual(sorted(mode_of.values()), ["D", "K", "P"])
        # the decision 800 ms after clients_go on the coordinator clock
        go = {x["block"]: x["perf_ns"] for x in co if x["event"] == "clients_go"}
        for x in (x for x in co if x["event"] == "decide_sent"):
            self.assertGreaterEqual(x["perf_ns"] - go[x["block"]], 800_000_000)
            self.assertLess(x["perf_ns"] - go[x["block"]], 1_500_000_000)
        # the forecasts: high side in this cell, the count and its horizon recounted from the service journal
        lf = [x for x in fore if x["event"] == "load_forecast"]
        self.assertEqual(len(lf), 3)
        self.assertTrue(all(x["side"] == "high" for x in lf), [x["value_permille"] for x in lf])
        self.assertEqual([(c["ok"], c["answer_ok"]) for c in AD.count_check(srv)], [(True, True)] * 3)
        for x in lf:
            h = AD.horizon_accepts(srv, x["count_id"])
            self.assertIsNotNone(h)
            self.assertIn(FC.coverage_of(x, h["accepts"]), ("covered", "not_covered"))
        # the decisions: shadow K, P, D before execution, the assigned one executed by the executor
        decs = {x["block"]: x for x in ctrl if x["event"] == "decision"}
        self.assertEqual(set(decs), set(blocks))
        seq = {(x["event"], x["block"]): x["seq"] for x in ctrl if x["event"] in ("decision", "decision_sent",
                                                                                     "action_ack")}
        applied = {x["decision_id"]: x for x in exe if x["event"] == "apply_received"}
        sent = {x["decision_id"]: x for x in ctrl if x["event"] == "decision_sent"}
        want = {"K": {"A": "no_change", "B": "no_change"}, "P": {"A": "switch_variant", "B": "switch_variant"},
                "D": {"A": "no_change", "B": "switch_variant"}}
        side = {"regular": "A", "additional": "B"}
        for b, dec in decs.items():
            self.assertLess(seq[("decision", b)], seq[("decision_sent", b)])
            self.assertLess(seq[("decision_sent", b)], seq[("action_ack", b)])
            self.assertEqual([s["mode"] for s in dec["shadow"]], ["K", "P", "D"])
            self.assertEqual(dec["pilot_mode"], mode_of[b])
            got = {side[decl[a["key"]]["side"]]: a["action"] for a in dec["assigned"]}
            self.assertEqual(got, want[mode_of[b]], mode_of[b])
            self.assertEqual(applied[dec["decision_id"]]["message_sha256"], sent[dec["decision_id"]]["message_sha256"])
            self.assertEqual([a["action"] for a in applied[dec["decision_id"]]["actions"]],
                             [a["action"] for a in dec["assigned"]])
            self.assertEqual([side[decl[t["key"]]["side"]] for t in dec["package"]["tasks"]],
                             [side[s] for s in blocks[b]["package_order"]])
        res = AD.rotation_binding(exe, rec)
        self.assertEqual(len(res["bindings"]), 3)                   # P: A and B, D: B
        self.assertTrue(all(x["confirmed"] and x["rotation_seq_matches"] for x in res["bindings"]))
        self.assertEqual(res["unbound_rotations"], [])
        self.assertEqual([(c["matches_journal"], c["digest_ok"]) for c in AD.observe_check(rec)], [(True, True)] * 3)
        # the cost of a change for A and its effect on B (PILOT76.md, sec. 4, cell 'high, running')
        lease = {(mode_of[x["block"]], side[x["side"]]): AD.lease_summary(rec, [x[f] for f in AD.KEY])
                 for x in decl.values()}
        self.assertEqual([(t["tick"], t["part"]) for t in lease[("P", "A")]["refusals"]], [(14, 3)])
        self.assertEqual([t["tick"] for t in lease[("P", "A")]["renewals"]], [14])
        self.assertIsNotNone(lease[("P", "A")]["refusals"][0]["accepted_after"])
        for m, s in (("P", "B"), ("D", "B")):
            self.assertEqual(([(t["tick"], t["part"]) for t in lease[(m, s)]["refusals"]], lease[(m, s)]["renewals"]),
                             ([(16, 3)], []), (m, s))
        for m, s in (("K", "A"), ("K", "B"), ("D", "A")):
            self.assertEqual((lease[(m, s)]["rotations"], lease[(m, s)]["refusals"]), ([], []), (m, s))
        # the block files: stand-block/2, prefix-variant1-74, the loader and its SHA-256; prefix-3.4 apart
        files = sorted((rd / "blocks").glob("block-*.json"))
        self.assertEqual([f.name for f in files], ["block-001.json", "block-002.json", "block-003.json"])
        bf = {x["block"]: x for x in co if x["event"] == "block_file"}
        outcomes = {}
        for f in files:
            doc = json.loads(f.read_text(encoding="utf-8"))
            self.assertEqual(bf[doc["block"]]["file_sha256"], hashlib.sha256(f.read_bytes()).hexdigest())
            self.assertEqual((doc["schema"], doc["rule_id"], doc["stand_version"], doc["journal_format"]),
                             ("stand-block/2", "prefix-variant1-74", "stand-v3.8", "stand-v3.8"))
            rp = doc["rule_program"]
            self.assertEqual((rp["program"], rp["sha256"], rp["loader"], rp["loader_sha256"]),
                             ("evaluate_v3.py", B38.BASE_SHA256, "base_v38.load_base", B38.program_sha256()))
            self.assertEqual(doc["historical_reconciliation"]["rule_id"], "prefix-3.4")
            self.assertEqual((doc["input_label"], doc["inputs_problems"]), ("received_segments", []))
            row = doc["row"]
            self.assertEqual((row["status"], row["integrity_accepted"], row["failures"]), ("confirmed", True, []),
                             doc["control"])
            outcomes[mode_of[doc["block"]]] = {k.split("/")[1]: v["outcome"] for k, v in doc["tasks_in_prefix"].items()}
        self.assertEqual(outcomes, {"K": {"A": "delivered", "B": "delivered"},
                                    "P": {"A": "delivered", "B": "not_delivered"},
                                    "D": {"A": "delivered", "B": "not_delivered"}})
        # the reference of the checker agrees with the diagnostic reference and the shadow decisions of D
        ref = REF.check_run(rd)
        self.assertTrue(ref["agrees"], ref["differences"])
        self.assertEqual(sorted(x["planned_reference"] for b in ref["blocks"] for x in b["tasks"].values()),
                         ["active"] * 3 + ["quiet"] * 3)
        self.assertEqual(list(STAND.glob("__pycache__")), [])


# ====================================================================== files

class Files38b(unittest.TestCase):
    def test_new_files_only_no_machine_paths_no_forbidden_words(self):
        marks = ["claude" + "-checks", "C:" + "/Users", "F:" + "/claude", "C:" + "\\Users", "F:" + "\\claude"]
        frozen = {e["path"] for e in json.loads((PILOT / "freeze76.json").read_text(encoding="utf-8"))["entries"]}
        texts = {name: (STAND / name).read_text(encoding="utf-8") for name in NEW_FILES}
        texts["test_stand_v38b.py"] = Path(__file__).read_text(encoding="utf-8")
        for name, text in texts.items():
            self.assertFalse(any(f.endswith("/" + name) for f in frozen), name)
            for m in marks:
                self.assertNotIn(m, text, name)
            low = text.lower()
            for w in WORDS:
                self.assertNotIn(w, low, (name, w))
        self.assertEqual({CO.FORMAT_V38, CT.FORMAT_V38, FC.FORMAT_V38, B38.FORMAT_V38}, {"stand-v3.8"})
        self.assertEqual(SC.FORMAT, "stand-v3.4")
        self.assertEqual(LP.LOAD_THRESHOLD_PERMILLE, FC.THRESHOLD)
        self.assertEqual([p for p in STAND.glob("__pycache__")], [])

    def test_the_loader_of_stand_v38(self):
        """base_v38.load_base: the substitutions are counted, stand-v3.8 is a format of the base with the rules of 3.4,
        and the schema of 3.8 is installed; prefix74.load adds the substitutions of 73 and 74 after them."""
        m = B38.load_base()
        self.assertEqual(m.FORMATS[-1], "stand-v3.8")
        self.assertIs(m.SCHEMAS["stand-v3.8"], m.SCHEMA_V38)
        self.assertEqual(m._V34_FAMILY, ("stand-v3.4", "stand-v3.8"))
        self.assertEqual(m.SCHEMA_V38["coordinator"]["decide_sent"], AD.COORDINATOR_V38["decide_sent"])
        self.assertEqual([n for _, _, n in B38.SUBSTITUTIONS], [8, 1, 1, 1])
        with mock.patch.object(B38, "SUBSTITUTIONS", B38.SUBSTITUTIONS + (("no such text", "x", 1),)):
            with self.assertRaises(B38.Refused):
                B38.load_base()
        mod = CO.module38()
        self.assertIs(mod._F74, S75.H)
        crecs = [{"event": "start", "journal_format": "stand-v3.8"},
                 {"event": "declare_background", "run_id": "1" * 32, "block": "2" * 32, "session": "3" * 32,
                  "task": "4" * 32, "operation": "5" * 32}]
        acc = {"event": "accept", "run_id": "1" * 32, "block": "2" * 32, "session": "3" * 32, "task": "4" * 32,
               "operation": "5" * 32}
        self.assertTrue(B38._v38_background(acc, crecs))
        self.assertFalse(B38._v38_background(dict(acc, task="6" * 32), crecs))
        self.assertFalse(B38._v38_background(acc, [dict(crecs[0], journal_format="stand-v3.6")] + crecs[1:]))


if __name__ == "__main__":
    unittest.main()
