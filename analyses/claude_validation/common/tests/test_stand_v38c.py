"""stand/ format stand-v3.8, stage 2, part 2 of pilot 76 (PILOT76.md, ред. 4; Codex message 78): the recount layer
(evaluate_v38), the bridge to the estimator of Codex (estimator_v38), the table of expectations (expected_v38) and
the addendum to the freeze (addendum_v38, pilot76/addendum76.json and ADDENDUM76.md, accepted by Codex in message 80:
a record whose sums are checked, not recomputed) and the second addendum before stage 2 (addendum2_v38,
pilot76/addendum76_2.json and ADDENDUM76_2.md: recomputed, closure included).

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_stand_v38c -v
    CV_MAIN132_ROOT=<checkout of main at 470724aa or later> python -X utf8 -B -m unittest tests.test_stand_v38c -v

Recount38c and Comparison38c use synthetic records (no process).  LiveRecount38c runs the coordinator as a separate
process on one triple of a synthetic plan of a test seed (3 blocks, small rates) in a temporary directory, then the
recount on it and on altered copies of it; every process ends; a skip (127.0.0.1 cannot be bound) is not a pass.
Bridge38c runs stand-ins of the estimator (small programs written into a temporary directory) as separate processes
(python -I -B); RealEstimator38c runs pilot132.py of Codex as a separate process in a copy of the frozen files, only
on synthetic inputs and only when CV_MAIN132_ROOT names a checkout of main with pilot132.py (otherwise skipped: a
skip is not a pass).  Expected38c and Addendum38c read the files of the branch; Addendum38c recomputes the sums and
the import closure (fresh interpreters under the audit hook, no write, no process, no socket).  The declared seeds of
the pilot are never used; no trial or main run of the pilot is started.
Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт.
"""
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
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
import addendum_v38 as ADD  # noqa: E402
import addendum2_v38 as ADD2  # noqa: E402
import estimator_v38 as ES  # noqa: E402
import evaluate_v38 as EV  # noqa: E402
import expected_v38 as EXP  # noqa: E402
import loop_v35 as LP  # noqa: E402
import plan_v38 as PL  # noqa: E402
import recipient_v38 as RV  # noqa: E402
import stand_common_v3 as SC  # noqa: E402
import test_stand_v38 as T1  # noqa: E402  (PY, ENV, LIVE, SKIP_LIVE)
import test_stand_v38b as T2  # noqa: E402  (synthetic_plan, WORDS)

PY = T1.PY
ENV = T1.ENV
NEW_FILES = ("evaluate_v38.py", "estimator_v38.py", "expected_v38.py", "addendum_v38.py", "addendum2_v38.py",
             "expected_v38.json", "expected_v38.md")
MAIN132 = os.environ.get("CV_MAIN132_ROOT")
HAS_MAIN132 = bool(MAIN132) and (Path(MAIN132) / ES.PILOT132).is_file()
SKIP_MAIN132 = ("CV_MAIN132_ROOT does not name a checkout of main with " + ES.PILOT132 + ": the estimator of Codex "
                "is not run; a skip is not a pass")
K = ("a" * 32, "b" * 32)


def uid():
    return T1.uid()


# ====================================================================== synthetic records

def rrec(seq, event, key, mono_ms, **f):
    """A record of the recipient journal of one task (five keys from key)."""
    return {"event": event, "role": "recipient", "clock_id": "recipient-1", "seq": seq, "mono_ns": mono_ms * 1_000_000,
            "perf_ns": mono_ms * 1_000_000, **dict(zip(AD.KEY, key)), **f}


def recipient_start(u=15_625_000):
    return {"event": "start", "role": "recipient", "clock_id": "recipient-1", "seq": 0, "mono_ns": 0,
            "clocks": {"monotonic": {"resolution_ns": u}, "perf_counter": {"resolution_ns": 100}}}


class Recount38c(unittest.TestCase):
    """The pure parts of the recount layer on synthetic records."""

    KEY = ("r" * 32, "b" * 32, "s" * 32, "t" * 32, "o" * 32)

    def test_losses_are_read_from_the_journal_only(self):
        k = self.KEY
        recs = [recipient_start(), rrec(1, "open", k, 0), rrec(2, "part", k, 200, tick=2, part=1),
                rrec(3, "observe", ("r" * 32, "b" * 32, None, None, None), 800),
                rrec(4, "rotation", k, 810, decision_id="d" * 32),
                rrec(5, "refusal", k, 1400, tick=14, part=2, status=410), rrec(6, "renewal", k, 1405, tick=14),
                rrec(7, "part", k, 1437, tick=14, part=2), rrec(8, "refusal", k, 1500, tick=15, part=3, status=410),
                rrec(9, "refusal", k, 2990, tick=29, part=3, status=410), rrec(10, "part", k, 3100, tick=31, part=3)]
        loss = EV.losses_of(recs, k, 3_000_000_000)
        self.assertEqual((loss["refusals_410"], loss["renewals"]), (3, 1))
        self.assertEqual([x["to_accepted_ns"] for x in loss["repeats"]], [37_000_000, 1_600_000_000, 110_000_000])
        # the first repeat in time; the two refusals of part 3 are repeated only after the deadline (3100 ms - u)
        self.assertEqual([x["repeat_class"] for x in loss["repeats"]], ["in_time", "late", "late"])
        self.assertEqual((loss["repeats_after_deadline"], loss["refusals_not_repeated"]), (2, 0))
        # a refusal never repeated
        loss2 = EV.losses_of(recs[:6], k, 3_000_000_000)
        self.assertEqual((loss2["refusals_410"], loss2["refusals_not_repeated"]), (1, 1))
        self.assertEqual(loss2["repeats"][0]["repeat_class"], "not_repeated")
        # nothing is written because a rotation was chosen: a rotation alone gives no loss
        loss3 = EV.losses_of(recs[:5], k, 3_000_000_000)
        self.assertEqual((loss3["refusals_410"], loss3["renewals"], loss3["rotations"]), (0, 0, [4]))
        # a repeat whose class against the deadline cannot be told (within the resolution of the clock) is a loss
        near = [recipient_start(), rrec(1, "open", k, 0), rrec(2, "refusal", k, 2900, tick=29, part=1, status=410),
                rrec(3, "renewal", k, 2901, tick=29), rrec(4, "part", k, 2995, tick=29, part=1)]
        loss4 = EV.losses_of(near, k, 3_000_000_000)
        self.assertEqual((loss4["repeats"][0]["repeat_class"], loss4["repeats_after_deadline"]), ("indeterminate", 1))

    def test_position_of_the_rotation(self):
        k = self.KEY
        recs = [recipient_start(), rrec(1, "open", k, 0), rrec(2, "part", k, 200, tick=2, part=1),
                rrec(4, "part", k, 1400, tick=14, part=2)]
        self.assertEqual(EV.position_of(recs, k, 3, 3), "before_next_part")
        self.assertEqual(EV.position_of(recs, k, 3, 5), "after_next_part")
        self.assertEqual(EV.position_of(recs, k, 3, None), "no_action")
        self.assertEqual(EV.position_of(recs, k, 4, 5), "no_next_part")      # every part before the snapshot
        refused = recs[:3] + [rrec(4, "refusal", k, 1400, tick=14, part=2, status=410)]
        self.assertEqual(EV.position_of(refused, k, 3, 5), "after_next_part")

    def test_background_apart_before_the_base(self):
        """Accept records in three classes; the check against the failures of the base."""
        task = ("1" * 32, "2" * 32, "3" * 32, "4" * 32, "5" * 32)
        bg = ("1" * 32, "2" * 32, "6" * 32, "7" * 32, "8" * 32)
        co = [{"event": "start", "role": "coordinator", "journal_format": "stand-v3.8"},
              {"event": "declare", **dict(zip(AD.KEY, task)), "request_ids": ["9" * 32]},
              {"event": "declare_background", **dict(zip(AD.KEY, bg))}]
        srv = [{"event": "start", "role": "service", "clock_id": "service-1", "seq": 1},
               {"event": "accept", "role": "service", "clock_id": "service-1", "seq": 2, "request_id": "9" * 32,
                **dict(zip(AD.KEY, task))},
               {"event": "accept", "role": "service", "clock_id": "service-1", "seq": 3,
                "request_id": "4" * 32 + ":005", **dict(zip(AD.KEY, task))},
               {"event": "accept", "role": "service", "clock_id": "service-1", "seq": 4, "request_id": "c" * 32,
                **dict(zip(AD.KEY, bg))},
               {"event": "accept", "role": "service", "clock_id": "service-1", "seq": 5, "request_id": "d" * 32,
                **dict(zip(AD.KEY, bg[:4] + ("e" * 32,)))},
               {"event": "answer", "role": "service", "clock_id": "service-1", "seq": 6, "accept_seq": 4,
                **dict(zip(AD.KEY, bg))}]
        sep = EV.separate_background({"coordinator.jsonl": co, "service-1.jsonl": srv})
        self.assertEqual((sep["planned"], sep["background"], sep["other"]), (2, 1, ["service-1:5"]))
        self.assertEqual(sep["per_block"], {"2" * 32: {"accepts": 1, "answers": 1}})
        self.assertEqual(sep["answers"], {"planned": 0, "background": 1, "other": 0})
        good = {"integrity": {"failures": [{"kind": "service_accept", "event_id": "service-1:5"}]}}
        self.assertTrue(EV.background_against_base(sep, good)["ok"])
        # the base names a background accept, or misses the other one: not ok
        bad = {"integrity": {"failures": [{"kind": "service_accept", "event_id": "service-1:4"}]}}
        r = EV.background_against_base(sep, bad)
        self.assertFalse(r["ok"])
        self.assertEqual((r["background_named_by_the_base"], r["other_not_named_by_the_base"]),
                         (["service-1:4"], ["service-1:5"]))
        r = EV.background_against_base(sep, {"integrity": {"failures": []}})
        self.assertEqual((r["ok"], r["other_not_named_by_the_base"]), (False, ["service-1:5"]))

    def chain_records(self, execute=True, refused=False, drop=()):
        return chain_records(execute, refused, drop)

    def test_the_chain_and_the_errors_row(self):
        b, j = self.chain_records()
        ch = EV.chain_of(b, j)
        self.assertEqual((ch["status"], ch["executed"], ch["missing"], ch["failures"]), ("complete", True, [], []))
        self.assertEqual(EV.delay_of(ch, 100)["state"], "held")
        # a trial run: recorded, not executed; not_executed expected in place of the executed part
        b, j = self.chain_records(execute=False)
        ch = EV.chain_of(b, j)
        self.assertEqual((ch["status"], ch["executed"]), ("recorded_not_executed", False))
        self.assertEqual(EV.delay_of(ch, 100)["state"], "not_executed")
        # records missing in the chain: each is named, and counted in the row 'errors'
        b, j = self.chain_records(drop=(("co", "decide_reply"), ("exe", "action_applied"), ("rec", "rotation")))
        ch = EV.chain_of(b, j)
        self.assertEqual(ch["status"], "incomplete")
        self.assertEqual(ch["missing"], ["action_applied", "rotation", "decide_reply"])
        # error replies of the loop, rejects of the block, client answers other than 200 and 410; the rejects in the
        # form the programs write them (no block field in a reject of the service or of the meter: meter_v3.py,
        # lines 263 and 282; service_v38), assigned to the block by the cut records of their journal
        b, j = self.chain_records(refused=True)
        cut = {"event": "cut", "run_id": "r" * 32, "block": b, "cut_id": "c" * 32}
        j["rec"] += [{"event": "reject", "seq": 40, "kind": "attempt", "reason": "tick", "message_sha256": "4" * 64,
                      **dict(zip(AD.KEY, ("r" * 32, b, "s" * 32, "t" * 32, "o" * 32)))}, {**cut, "seq": 50}]
        j["srv"] = [{"event": "start", "seq": 1}, {"event": "reject", "seq": 3, "kind": "bg", "reason": "request_id",
                                                  "message_sha256": "5" * 64}, {**cut, "seq": 5},
                    {"event": "reject", "seq": 7, "kind": "invalid", "reason": "message type",
                     "message_sha256": "6" * 64}]
        j["meter"] = [{"event": "start", "seq": 1}, {"event": "reject", "seq": 2, "kind": "block",
                                                    "reason": "block already registered",
                                                    "message_sha256": "7" * 64}, {**cut, "seq": 4}]
        j["clients"] = {"client-x.jsonl": [{"event": "ready", "task": "t1"}, {"event": "answer", "status": 200},
                                           {"event": "answer", "status": 410}, {"event": "answer",
                                                                                "status": "no_reply"},
                                           {"event": "answer", "status": "connection:ConnectionRefusedError"}]}
        ch = EV.chain_of(b, j)
        self.assertEqual((ch["status"], ch["executed"]), ("refused", False))
        rejects = {role: EV.rejects_by_block(j[name], [b])[0] for role, name in (("recipient", "rec"),
                                                                                 ("service", "srv"),
                                                                                 ("meter", "meter"))}
        self.assertEqual(EV.rejects_by_block(j["srv"], [b])[1], [7])      # after the last cut: no block
        bg = [{"event": "request", "status": "ok"}, {"event": "request", "status": "timeout"}]
        err = EV.errors_of(b, ch, j, {"A": {"task": "t1"}}, {"error_accepts": 3}, bg, rejects)
        self.assertEqual(err["reject_records"], {r: {"count": 1, "reason": None}
                                                 for r in ("recipient", "service", "meter")})
        self.assertEqual(err["client_answers_not_200_or_410"], 2)
        self.assertEqual(err["background_requests_not_ok"], 1)
        self.assertEqual(err["loop_error_replies"], {"forecast_failed": 1, "decide_refused": 1,
                                                     "action_ack_not_ok": 0, "decide_reply_not_ok": 1})
        self.assertEqual(err["forecast_error_accepts"], 3)
        self.assertEqual(err["count"], 3 + 2 + 1 + 3)
        # a journal without the cut of the block: its rejects cannot be assigned, the count is null with the reason
        rejects["meter"] = EV.rejects_by_block([x for x in j["meter"] if x["event"] != "cut"], [b])[0]
        err = EV.errors_of(b, ch, j, {"A": {"task": "t1"}}, {"error_accepts": 3}, bg, rejects)
        self.assertEqual((err["reject_records"]["meter"]["count"], err["count"]), (None, None))
        self.assertIn("no cut of the block", err["count_unknown_because"][0])

    def test_binding_failures_of_the_chain(self):
        b, j = self.chain_records()
        dec = next(r for r in j["ctrl"] if r["event"] == "decision")
        dec["assigned"] = dec["shadow"][0]["actions"]          # the assigned decision is not that of its mode
        ch = EV.chain_of(b, j)
        self.assertEqual(ch["status"], "unbound")
        self.assertIn("the assigned decision is not the shadow decision of its mode", ch["failures"])
        b, j = self.chain_records()
        dec = next(r for r in j["ctrl"] if r["event"] == "decision")
        dec["shadow"][1]["actions"][0]["action"] = "no_change"   # not loop_v35.decide
        self.assertIn("shadow decision of P differs from loop_v35.decide", EV.chain_of(b, j)["failures"])
        b, j = self.chain_records()
        next(r for r in j["exe"] if r["event"] == "apply_received")["message_sha256"] = "9" * 64
        self.assertIn("apply_received does not match decision_sent", EV.chain_of(b, j)["failures"])


def chain_records(execute=True, refused=False, drop=(), stage=1):
    """The decision chain of one block in the form the programs write it (coordinator with the declarations of the two
    tasks, controller, executor, recipient with the observe record and its snapshot, forecaster); the package is
    package_from_observe of that snapshot.  Stage 1: К, П, Д with the diagnostic reference (A quiet, B active); stage 2:
    К, П, Ф with the labels of the estimator in the package (A quiet, B active)."""
    from sidecheck_v38 import package_from_observe, package_sha256
    b, run = "b" * 32, "r" * 32
    ka, kb = K
    value = 750
    ids = {ka: ("5" * 32, "6" * 32, "8" * 32), kb: ("5" * 32, "7" * 32, "9" * 32)}
    labels = {ka: "quiet", kb: "active"}
    modes = ("K", "P", "D") if stage == 1 else ("K", "P", "F")
    shadow = [{"mode": m, "policy": EV.LP_POLICY[m], "actions": [
        {"key": k, "phase": labels[k] if m in ("D", "F") else None,
         "action": LP.decide(EV.LP_POLICY[m], value, labels[k] if m in ("D", "F") else None)} for k in (ka, kb)]}
        for m in modes]
    assigned = shadow[1]["actions"]
    snap = [{"session": s, "task": t, "operation": o, "records": [{"seq": 5 + i, "event": "open", "tick": None,
                                                                   "part": None, "status": 200,
                                                                   "payload_bytes": None}],
             "lines": [{"seq": 7 + i, "bytes": 598, "occurred_ns": 200_000_000, "received_ns": 200_001_000}],
             "lines_complete": True, "lines_reason": None} for i, (s, t, o) in enumerate(ids.values())]
    line_clock = {"start_seq": 4, "until_ns": 812_000_000}
    reply = {"clock_id": "recipient-1", "observe_id": "e" * 32, "observe_seq": 30, "snapshot_sha256": "2" * 64,
             "line_clock": line_clock, "tasks": snap}
    pkg = package_from_observe(run, b, "d" * 32, reply, {ids[k][1]: k for k in ids}, [ids[ka][1], ids[kb][1]],
                               forecast={"forecast_id": "f" * 32, "value_permille": value})
    if stage == 2:
        for t in pkg["tasks"]:
            t["label"] = {"value": labels[t["key"]], "reason": "immediate", "age_bound_ns": 1,
                          "program_sha256": "0" * 64}
    co = [{"event": "declare", "block": b, "run_id": run, "session": s, "task": t, "operation": o, "key": k,
           "side": "regular" if k == ka else "additional", "seq": 3 + i, "clock_id": "co"}
          for i, (k, (s, t, o)) in enumerate(ids.items())]
    co += [{"event": "decide_sent", "block": b, "policy": "direct_rule", "execute": execute,
            "message_sha256": "1" * 64, "seq": 10, "clock_id": "co"},
           {"event": "decide_reply", "block": b, "reply_status": "ok" if not refused else 502,
            "decision_id": None if refused else "d" * 32, "seq": 11, "clock_id": "co"}]
    ctrl = [{"event": "decide_received", "block": b, "policy": "direct_rule", "message_sha256": "1" * 64,
             "seq": 2, "perf_ns": 1_000, "clock_id": "ctl"},
            {"event": "observe_received", "block": b, "observe_id": "e" * 32, "observe_seq": 30,
             "snapshot_sha256": "2" * 64, "recipient_clock_id": "recipient-1", "seq": 3, "perf_ns": 1_500,
             "clock_id": "ctl"}]
    if refused:
        ctrl.append({"event": "decide_refused", "block": b, "step": "forecast", "reason": "x", "seq": 4,
                     "clock_id": "ctl"})
    else:
        ctrl += [{"event": "forecast_received", "block": b, "forecast_id": "f" * 32, "value_permille": value,
                  "seq": 4, "perf_ns": 1_800, "clock_id": "ctl"},
                 {"event": "decision", "block": b, "decision_id": "d" * 32, "policy": "direct_rule",
                  "pilot_mode": "P", "stage": stage, "package": pkg, "package_sha256": package_sha256(pkg),
                  "diagnostic_reference": dict(labels) if stage == 1 else None, "shadow": shadow,
                  "assigned": assigned, "inputs": ["f" * 32, "e" * 32], "seq": 5, "perf_ns": 2_000,
                  "clock_id": "ctl"}]
        if execute:
            ctrl += [{"event": "decision_sent", "block": b, "decision_id": "d" * 32, "message_sha256": "3" * 64,
                      "seq": 6, "clock_id": "ctl"},
                     {"event": "action_ack", "block": b, "decision_id": "d" * 32, "reply_status": "ok",
                      "seq": 7, "perf_ns": 90_000_000, "clock_id": "ctl"}]
        else:
            ctrl.append({"event": "not_executed", "block": b, "decision_id": "d" * 32, "reason": "trial",
                         "seq": 6, "clock_id": "ctl"})
    exe = []
    rec = [{"event": "observe", "block": b, "observe_id": "e" * 32, "seq": 30, "snapshot_sha256": "2" * 64,
            "clock_id": "recipient-1", "run_id": run, "tasks": copy.deepcopy(snap), "line_clock": dict(line_clock)}]
    if execute and not refused:
        exe = [{"event": "apply_received", "block": b, "decision_id": "d" * 32, "message_sha256": "3" * 64,
                "actions": [{"key": a["key"], "action": a["action"]} for a in assigned], "seq": 2}]
        for i, a in enumerate(assigned):
            exe.append({"event": "action_applied", "block": b, "decision_id": "d" * 32, "key": a["key"],
                        "action": a["action"], "confirmed": True, "seq": 3 + i})
            rec.append({"event": "rotation", "block": b, "decision_id": "d" * 32, "seq": 31 + i,
                        "clock_id": "recipient-1"})
    fore = [{"event": "load_forecast", "block": b, "forecast_id": "f" * 32, "value_permille": value,
             "count_id": "c" * 32, "seq": 2}] if not refused else [
        {"event": "forecast_failed", "block": b, "forecast_id": "f" * 32, "seq": 2}]
    j = {"co": co, "ctrl": ctrl, "exe": exe, "rec": rec, "fore": fore, "meter": [], "clients": {}}
    for name, event in drop:
        j[name] = [r for r in j[name] if r.get("event") != event]
    return b, j


# ====================================================================== the comparison by cells

def row(triple, mode, b, a410=0, renew=0, executed=True, cell="c2", side="high", labels=("quiet", "active"),
        a="delivered"):
    """A row of the recount (synthetic): its package recorded (package_sha256), its labels recorded."""
    return {"triple": triple, "pilot_mode": mode, "cell": cell,
            "decision": {"executed": executed, "decision_id": "d" * 32, "package_sha256": "0" * 64},
            "forecast": {"side": side, "coverage": "covered"}, "delay": {"state": "held"}, "errors": {"count": 0},
            "joint": {"mark": "open"}, "usable_3_5": True,
            "tasks": {"A": {"outcome": a, "losses": {"refusals_410": a410, "renewals": renew,
                                                     "repeats_after_deadline": 0, "refusals_not_repeated": 0},
                            "label": {"value": labels[0], "reference": labels[0], "recorded": True},
                            "execution": {"position": "no_action"}},
                      "B": {"outcome": b, "label": {"value": labels[1], "reference": labels[1], "recorded": True},
                            "execution": {"position": "no_action"}}}}


class Comparison38c(unittest.TestCase):
    def test_neutral_categories_by_cell(self):
        rows = [row(1, "K", "delivered"), row(1, "P", "not_delivered_confirmed", 1, 1),
                row(1, "D", "not_delivered_confirmed"),
                row(2, "K", "delivered"), row(2, "P", "unknown", 1, 1), row(2, "D", "not_delivered_confirmed",
                                                                            executed=False)]
        c = EV.compare(rows, 1)["c2"]
        self.assertEqual(c["triples"], 2)
        kp, pd = c["pairs"]["K-P"], c["pairs"]["P-D"]
        self.assertEqual(kp["B_outcome"], {"B_stopped_only_in_P": 1, "at_least_one_unknown": 1, "of": 2})
        self.assertEqual(kp["refusals_410"], {"fewer_A_losses_in_K": 2, "of": 2})
        self.assertEqual(pd["B_outcome"], {"same": 1, "at_least_one_unknown": 1, "of": 2})
        # the losses of a block that was not executed are unknown in the comparison
        self.assertEqual(pd["renewals"], {"fewer_A_losses_in_D": 1, "at_least_one_unknown": 1, "of": 2})
        self.assertEqual(c["joint_tables"]["P"]["A_x_B"], {"A=delivered|B=not_delivered_confirmed": 1,
                                                           "A=delivered|B=unknown": 1})
        self.assertEqual(c["triples_with_equal_side_and_labels"], {"numerator": 2, "denominator": 2})
        # no sum over cells: every cell stands alone
        rows.append(row(3, "K", "delivered", cell="c1", side="low"))
        self.assertEqual(sorted(EV.compare(rows, 1)), ["c1", "c2"])

    def test_direction_of_the_categories(self):
        """Either mode of a pair may stop B or lose less of A; the category names the mode that did."""
        self.assertEqual(EV._b_category("not_delivered_confirmed", "delivered", "P", "D"), "B_stopped_only_in_P")
        self.assertEqual(EV._b_category("delivered", "not_delivered_confirmed", "P", "D"), "B_stopped_only_in_D")
        self.assertEqual(EV._loss_category(1, 0, "P", "D"), "fewer_A_losses_in_D")
        self.assertEqual(EV._loss_category(0, 1, "P", "D"), "fewer_A_losses_in_P")
        self.assertEqual(EV._loss_category(None, 1, "P", "D"), "at_least_one_unknown")
        # a wrong label of Д in the high running cell: B passes in Д and is stopped in П
        rows = [row(1, "K", "delivered"), row(1, "P", "not_delivered_confirmed", 1, 1), row(1, "D", "delivered")]
        c = EV.compare(rows, 1)["c2"]["pairs"]
        self.assertEqual(c["P-D"]["B_outcome"], {"B_stopped_only_in_P": 1, "of": 1})
        self.assertEqual(c["P-D"]["refusals_410"], {"fewer_A_losses_in_D": 1, "of": 1})
        self.assertEqual(c["K-D"]["B_outcome"], {"same": 1, "of": 1})

    def test_triples_with_equal_side_and_labels(self):
        rows = [row(1, "K", "delivered"), row(1, "P", "delivered", side="low"), row(1, "F", "delivered"),
                row(2, "K", "delivered"), row(2, "P", "delivered"), row(2, "F", "delivered", labels=(None, "active"))]
        c = EV.compare(rows, 2)["c2"]
        # the label 'нет' recorded in a package is a known label: triple 2 differs, it is not unknown
        self.assertEqual((c["triples_with_equal_side_and_labels"], c["triples_differing"], c["triples_unknown"]),
                         ({"numerator": 0, "denominator": 2}, [1, 2], []))
        rows[5]["tasks"]["A"]["label"]["value"] = "quiet"
        rows[1]["forecast"]["side"] = "high"
        self.assertEqual(EV.compare(rows, 2)["c2"]["triples_equal"], [1, 2])

    def test_trial_view_counts_tasks_with_different_actions(self):
        r1 = row(1, "K", "delivered")
        r1["shadow"] = {"A": {"K": "no_change", "P": "switch_variant", "F": "no_change"},
                        "B": {"K": "no_change", "P": "switch_variant", "F": "switch_variant"}}
        tv = EV.trial_view([r1], 2)["c2"]
        self.assertEqual({k: v["differ"] for k, v in tv["pairs"].items()},
                         {"K-P": {"numerator": 2, "denominator": 2}, "K-F": {"numerator": 1, "denominator": 2},
                          "P-F": {"numerator": 1, "denominator": 2}})
        self.assertEqual(tv["label_x_reference"], {"A:quiet|quiet": 1, "B:active|active": 1, "of": 2})
        self.assertEqual(tv["no_decision"], {"tasks": {"numerator": 0, "denominator": 2}, "reasons": {}})


# ====================================================================== live: one triple, the recount

def _rewrite(path: Path, recs: list) -> None:
    path.write_bytes(b"".join(SC.canonical_line(r) for r in recs))


@unittest.skipUnless(T1.LIVE, T1.SKIP_LIVE)
class LiveRecount38c(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        d = Path(cls.td.name)
        plan = T2.synthetic_plan()
        (d / "plan.json").write_text(PL.dumps(plan), encoding="utf-8", newline="\n")
        r = subprocess.run(PY + [str(STAND / "coordinator_v38.py"), str(d / "ev"), "--plan", str(d / "plan.json"),
                                 "--run-kind", "test"], capture_output=True, env=ENV, timeout=600, cwd=str(d))
        cls.rc, cls.err = r.returncode, r.stderr.decode("utf-8", "replace")[-3000:]
        cls.ev = d / "ev"
        cls.res = EV.evaluate_evidence(cls.ev) if r.returncode == 0 else None

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def setUp(self):
        self.assertEqual(self.rc, 0, self.err)

    def test_outcomes_losses_and_the_preliminary_row(self):
        res = self.res
        self.assertEqual((res["stage"], res["blocks"], res["tasks"]), (1, 3, 6))
        run = res["runs"][0]
        self.assertEqual(run["problems_v38"], [])
        self.assertEqual((run["recount"]["integrity_accepted"], run["recount"]["journals_without_integrity"],
                          run["recount"]["block_files_given_to_the_base"]), (True, [], False))
        self.assertEqual(run["recount"]["base"]["loader"], "base_v38.load_base")
        self.assertTrue(run["reference"]["agrees"])
        # the background apart: every background accept is declared, none is named by the base, nothing else
        bg = run["background"]
        self.assertEqual((bg["declared_background_clients"], bg["other"], bg["base"]["ok"]), (3, [], True))
        self.assertEqual(sum(x["accepts"] for x in bg["per_block"].values()), bg["background"])
        self.assertGreater(bg["background"], 0)
        by_mode = {b["pilot_mode"]: b for b in run["blocks"]}
        self.assertEqual({m: (b["tasks"]["A"]["outcome"], b["tasks"]["B"]["outcome"]) for m, b in by_mode.items()},
                         {"K": ("delivered", "delivered"), "P": ("delivered", "not_delivered_confirmed"),
                          "D": ("delivered", "not_delivered_confirmed")})
        for m, b in by_mode.items():
            self.assertEqual((b["chain"]["status"], b["decision"]["executed"], b["delay"]["state"], b["usable_3_5"]),
                             ("complete", True, "held", True), m)
            self.assertEqual(b["errors"]["count"], 0, (m, b["errors"]))
            # the preliminary row: recomputed from the received segments, byte for byte; next to the outcome
            pre = b["preliminary"]
            self.assertEqual((pre["status"], pre["rule_id"], pre["problems"]), ("verified", "prefix-variant1-74", []))
            self.assertEqual(pre["historical_prefix_3_4"]["rule_id"], "prefix-3.4")
            want = {"delivered": "delivered", "not_delivered_confirmed": "not_delivered"}
            self.assertEqual({s: pre["tasks_in_prefix"][s]["outcome"] for s in "AB"},
                             {s: want[b["tasks"][s]["outcome"]] for s in "AB"}, m)
            # the forecast of the high cell, its horizon and coverage on the service clock
            f = b["forecast"]
            self.assertEqual((f["present"], f["side"], f["side_as_target"], f["received_before_decision"]),
                             (True, "high", True, True))
            self.assertIn(f["coverage"], ("covered", "not_covered"))
            self.assertEqual(f["error_accepts"], f["point_accepts"] - f["actual_accepts"])
            # the CPU time of the service between adjacent readings of its process: after the cut of the block before,
            # and for the first block the reading right after the start record of the service (the review of part 3)
            cpu = b["load"]["cpu_service"]
            self.assertEqual((cpu["status"], cpu["uncertainty_ns"]), ("measured", 15_625_000), m)
            self.assertGreaterEqual(cpu["cpu_ns"], 0)
            self.assertEqual(cpu["from_the_start_reading"], b["order"] == 1, m)
        # the cost of the change for A, from the journal only: P one 410, one renewal, repeated in time
        a = by_mode["P"]["tasks"]["A"]["losses"]
        self.assertEqual((a["refusals_410"], a["renewals"], a["repeats_after_deadline"], a["refusals_not_repeated"],
                          a["agrees_with_client"]), (1, 1, 0, 0, True))
        self.assertEqual(a["repeats"][0]["repeat_class"], "in_time")
        for m in ("K", "D"):
            self.assertEqual((by_mode[m]["tasks"]["A"]["losses"]["refusals_410"],
                              by_mode[m]["tasks"]["A"]["losses"]["renewals"]), (0, 0), m)
        # the position of the rotations
        self.assertEqual({m: (b["tasks"]["A"]["execution"]["position"], b["tasks"]["B"]["execution"]["position"])
                          for m, b in by_mode.items()},
                         {"K": ("no_action", "no_action"), "P": ("before_next_part", "before_next_part"),
                          "D": ("no_action", "before_next_part")})
        self.assertTrue(all(b["tasks"][s]["execution"]["binding_ok"] in (None, True) for b in run["blocks"]
                            for s in "AB"))
        # the input of Д against the reference, per task
        self.assertEqual({(s, b["tasks"][s]["label"]["agreement"]) for b in run["blocks"] for s in "AB"},
                         {("A", "agree"), ("B", "agree")})

    def test_comparison_against_the_expectations(self):
        cmp = self.res["comparison"]
        c2 = cmp["all_triples"]["c2"]
        self.assertEqual(c2["pairs"]["K-P"]["B_outcome"], {"B_stopped_only_in_P": 1, "of": 1})
        self.assertEqual(c2["pairs"]["K-D"]["B_outcome"], {"B_stopped_only_in_D": 1, "of": 1})
        self.assertEqual(c2["pairs"]["P-D"]["B_outcome"], {"same": 1, "of": 1})
        self.assertEqual(c2["pairs"]["P-D"]["refusals_410"], {"fewer_A_losses_in_D": 1, "of": 1})
        self.assertEqual(c2["triples_with_equal_side_and_labels"], {"numerator": 1, "denominator": 1})
        exp = cmp["against_expectations"]["c2"]
        self.assertTrue(all(x["matches_expectation"] for x in exp.values()), exp)
        self.assertEqual(exp["P-D B_outcome"]["zero_kind"], "zero_with_the_reference_label")
        self.assertEqual(cmp["triples_all_usable_3_5"]["c2"]["triples"], 1)
        self.assertIsNone(cmp["trial"])
        # the shadow decisions of the three packages (high forecast in every block): К and П differ for A and B,
        # К and Д for B only, П and Д for A only
        tv = EV.trial_view([b for r in self.res["runs"] for b in r["blocks"]], 1)["c2"]
        self.assertEqual({k: v["differ"] for k, v in tv["pairs"].items()},
                         {"K-P": {"numerator": 6, "denominator": 6}, "K-D": {"numerator": 3, "denominator": 6},
                          "P-D": {"numerator": 3, "denominator": 6}})
        self.assertEqual(tv["label_x_reference"], {"A:quiet|quiet": 3, "B:active|active": 3, "of": 6})

    def copy_run(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        dst = Path(td.name) / "triple-01"
        shutil.copytree(self.ev / "triple-01", dst)
        return dst

    def test_a_recipient_journal_without_integrity_gives_unknown_next_to_the_preliminary_row(self):
        """Variant 1 of 73: a line of the recipient journal removed; every task on that clock is unknown
        (journal_integrity), the issued row of the block files (received segments) is still verified and shown."""
        d = self.copy_run()
        f = next((d / "journals").glob("recipient-*.jsonl"))
        recs = T1.records(f)
        i = next(n for n, r in enumerate(recs) if r["event"] == "heartbeat" and n > 40)
        _rewrite(f, recs[:i] + recs[i + 1:])
        res = EV.recount_run(d)
        self.assertIn(f.stem, res["recount"]["journals_without_integrity"])
        for b in res["blocks"]:
            for s in "AB":
                self.assertEqual((b["tasks"][s]["outcome"], b["tasks"][s]["recount"]["base_reason_code"]),
                                 ("unknown", "journal_integrity"), (b["pilot_mode"], s))
            self.assertEqual(b["preliminary"]["status"], "verified")
            self.assertIn(b["preliminary"]["tasks_in_prefix"]["A"]["outcome"], ("delivered",))
            self.assertEqual(b["joint"]["mark"], "open")

    def test_an_undeclared_accept_is_named_by_the_base(self):
        """A background accept whose keys are not declared is no longer background: the base names it (service_accept),
        every declared one stays apart."""
        d = self.copy_run()
        f = next((d / "journals").glob("service-*.jsonl"))
        recs = T1.records(f)
        co = T1.records(d / "journals" / "coordinator.jsonl")
        bgkeys = {tuple(r[k] for k in AD.KEY) for r in co if r["event"] == "declare_background"}
        i = next(n for n, r in enumerate(recs) if r["event"] == "accept" and tuple(r[k] for k in AD.KEY) in bgkeys)
        recs[i] = dict(recs[i], task=uid())
        _rewrite(f, recs)
        res = EV.recount_run(d)
        bg = res["background"]
        self.assertEqual(bg["other"], [f"{recs[i]['clock_id']}:{recs[i]['seq']}"])
        self.assertTrue(bg["base"]["ok"], bg["base"])
        self.assertIn("service_accept", {x["kind"] for x in res["recount"]["failures"]})

    def test_a_block_file_changed_after_it_was_issued(self):
        d = self.copy_run()
        f = d / "blocks" / "block-002.json"
        doc = json.loads(f.read_text(encoding="utf-8"))
        doc["row"]["pair_outcome_prefix"] = "unknown"
        f.write_text(json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1) + "\n", encoding="utf-8",
                     newline="\n")
        res = EV.recount_run(d)
        pre = {b["order"]: b["preliminary"] for b in res["blocks"]}
        self.assertEqual((pre[1]["status"], pre[3]["status"]), ("verified", "verified"))
        self.assertEqual(pre[2]["status"], "differs")
        self.assertIn("the file differs from its recomputation from the received segments", pre[2]["problems"])
        self.assertTrue(any("SHA-256 differs" in x for x in pre[2]["problems"]))

    def test_a_decision_that_did_not_reach_the_executor_is_not_executed(self):
        """The apply_received of the block of П removed from the executor journal: the block is 'не исполнен', its
        outcomes and the losses of A are unknown in the comparison, the recount stays next to them."""
        d = self.copy_run()
        co = T1.records(d / "journals" / "coordinator.jsonl")
        b = next(r["block"] for r in co if r["event"] == "declare_block" and r["pilot_mode"] == "P")
        f = next((d / "loop").glob("executor-*.jsonl"))
        recs = T1.records(f)
        _rewrite(f, [r for r in recs if not (r["event"] == "apply_received" and r["block"] == b)])
        res = EV.recount_run(d)
        row = next(x for x in res["blocks"] if x["pilot_mode"] == "P")
        self.assertEqual((row["decision"]["executed"], row["decision"]["label"]), (False, "не исполнен"))
        self.assertIn("apply_received", row["chain"]["missing"])
        self.assertEqual({s: (row["tasks"][s]["outcome"], row["tasks"][s]["outcome_reason"]) for s in "AB"},
                         {s: ("unknown", "not_executed") for s in "AB"})
        self.assertEqual((row["tasks"]["A"]["recount_outcome"], row["tasks"]["B"]["recount_outcome"]),
                         ("delivered", "not_delivered_confirmed"))
        self.assertFalse(row["usable_3_5"])
        self.assertTrue(any(x["kind"] == "sequence" for x in res["problems_v38"]))
        rows = [x for x in res["blocks"]]
        c2 = EV.compare(rows, 1)["c2"]["pairs"]
        self.assertEqual(c2["K-P"]["B_outcome"], {"at_least_one_unknown": 1, "of": 1})
        self.assertEqual(c2["K-P"]["refusals_410"], {"at_least_one_unknown": 1, "of": 1})
        self.assertEqual(c2["K-D"]["B_outcome"], {"B_stopped_only_in_D": 1, "of": 1})

    def test_answers_410_of_the_client_against_the_recipient(self):
        """The partial cross-check of PILOT76.md, sec. 8: the answers 410 in the journal of the client of A (block of П)
        against the refusal records of the recipient."""
        d = self.copy_run()
        co = T1.records(d / "journals" / "coordinator.jsonl")
        b = next(r["block"] for r in co if r["event"] == "declare_block" and r["pilot_mode"] == "P")
        task = next(r["task"] for r in co if r["event"] == "declare" and r["block"] == b and r["side"] == "regular")
        f = d / "journals" / f"client-{task}.jsonl"
        recs = T1.records(f)
        i = next(n for n, r in enumerate(recs) if r["event"] == "answer" and r["status"] == 410)
        recs[i] = dict(recs[i], status=200)
        _rewrite(f, recs)
        row = next(x for x in EV.recount_run(d)["blocks"] if x["pilot_mode"] == "P")
        loss = row["tasks"]["A"]["losses"]
        self.assertEqual((loss["refusals_410"], loss["client_answers_410"], loss["agrees_with_client"]), (1, 0, False))

    def test_keys_and_unconfirmed_of_a_block_file_against_the_coordinator(self):
        d = self.copy_run()
        f = d / "blocks" / "block-001.json"
        doc = json.loads(f.read_text(encoding="utf-8"))
        doc["keys"]["tasks"].reverse()
        doc["unconfirmed"].append({"source": "meter", "event_id": "x:1", "reason": "none"})
        f.write_text(json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1) + "\n", encoding="utf-8",
                     newline="\n")
        pre = EV.recount_run(d)["blocks"][0]["preliminary"]
        self.assertEqual(pre["status"], "differs")
        self.assertIn("keys differ from the declaration and the cut round of the block", pre["problems"])
        self.assertIn("unconfirmed differs from the unconfirmed records of the block", pre["problems"])

    def test_the_command_line(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        out = Path(td.name) / "r.json"
        r = subprocess.run(PY + [str(STAND / "evaluate_v38.py"), str(self.ev), "--out", str(out)],
                           capture_output=True, env=ENV, timeout=300, cwd=td.name)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
        doc = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual((doc["format"], doc["blocks"]), ("evaluate-v38", 3))
        r = subprocess.run(PY + [str(STAND / "evaluate_v38.py"), str(Path(td.name) / "absent")],
                           capture_output=True, env=ENV, timeout=60, cwd=td.name)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(list(STAND.glob("__pycache__")), [])


# ====================================================================== the bridge to the estimator

STANDINS = {
    "no_ready": "import time\ntime.sleep(30)\n",
    "ended": "import sys\nprint('{\"ready\":true}', flush=True)\nsys.stdin.buffer.readline()\n",
    "slow": "import sys, time\nprint('{\"ready\":true}', flush=True)\nsys.stdin.buffer.readline()\ntime.sleep(30)\n",
    "garbage": "import sys\nprint('{\"ready\":true}', flush=True)\nsys.stdin.buffer.readline()\nprint('not json')\n",
    "bad_ready": "import sys\nprint('hello', flush=True)\nsys.stdin.buffer.readline()\nprint('{}', flush=True)\n",
    "invalid_record": ("import sys\nprint('{\"ready\":true}', flush=True)\nsys.stdin.buffer.readline()\n"
                       "print('{\"reason\":\"invalid_record\",\"tasks\":[]}', flush=True)\n"),
    # a well-formed reply: the first task active (q3), the second quiet (q0); WRONG_SESSION and REPEATED variants
    "good": ("import json, sys\nprint('{\"ready\":true}', flush=True)\nb = json.loads(sys.stdin.buffer.readline())\n"
             "r = b['until_ns'] // 200000000 * 200000000\nMODE = 'good'\n"
             "rows = [dict(task=t['task'], request_ns=r, reason='immediate', possible=[3 if i == 0 else 0], "
             "label='active' if i == 0 else 'quiet') for i, t in enumerate(b['tasks'])]\n"
             "if MODE == 'wrong_session': b['session'] = 'x' * 16\n"
             "if MODE == 'repeated': rows[1]['task'] = rows[0]['task']\n"
             "print(json.dumps(dict(session=b['session'], until_ns=b['until_ns'], tasks=rows)), flush=True)\n"),
}
STANDINS["wrong_session"] = STANDINS["good"].replace("MODE = 'good'", "MODE = 'wrong_session'")
STANDINS["repeated"] = STANDINS["good"].replace("MODE = 'good'", "MODE = 'repeated'")


def standin_at_use(block, reply, elapsed_ns):
    """A stand-in with the interface of pilot132.at_use (tests of the bridge only): labels of the reply, age bound."""
    request = block["until_ns"] // ES.REQUEST_NS * ES.REQUEST_NS
    age = block["until_ns"] - request + elapsed_ns
    out = {}
    for r in reply["tasks"]:
        expired = age >= ES.DUE_NS
        out[r["task"]] = {"label": None if expired else r["label"], "reason": "expired" if expired else r["reason"],
                          "age_bound_ns": age}
    return out


def reg(*ms, nbytes=128):
    return {"complete": True, "lines": [{"occurred_ns": t * 1_000_000, "received_ns": t * 1_000_000, "bytes": nbytes}
                                        for t in ms]}


class Bridge38c(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.dir = Path(self.td.name)
        for name, text in STANDINS.items():
            (self.dir / f"{name}.py").write_text(text, encoding="utf-8", newline="\n")

    def test_the_input_holds_only_aliases_sizes_and_moments(self):
        tasks = [{"ref": K[0], "registration": reg(200, 600)}, {"ref": K[1], "registration": reg(100, 200, 600)}]
        block, refs, reasons = ES.make_input(804_000_000, tasks)
        self.assertEqual(set(block), {"session", "until_ns", "tasks"})
        self.assertEqual([set(t) for t in block["tasks"]], [{"task", "complete", "events"}] * 2)
        self.assertEqual({k for t in block["tasks"] for e in t["events"] for k in e},
                         {"occurred_ns", "received_ns", "bytes"})
        names = [block["session"]] + [t["task"] for t in block["tasks"]]
        self.assertEqual(len(set(names)), 3)
        self.assertTrue(all(re.fullmatch("[a-z0-9]{12,64}", n) for n in names))
        self.assertEqual(sorted(refs.values()), sorted(K))
        self.assertEqual(reasons, {})
        text = ES.input_line(block).decode("utf-8")
        for word in K + ("regular", "additional", "attempt", "renew", "probe", "part", "status", "template",
                         "active", "quiet", "reference", "policy", "forecast", "outcome"):
            self.assertNotIn(word, text)
        # a fresh pair of aliases per block
        self.assertNotEqual(ES.make_input(804_000_000, tasks)[0]["session"], block["session"])

    def test_unregistered_or_inconsistent_lines_are_never_completed(self):
        for bad in ({"complete": True, "lines": [{"occurred_ns": 5, "received_ns": 4, "bytes": 1}]},
                    {"complete": True, "lines": [{"occurred_ns": 1, "received_ns": 1, "bytes": 0}]},
                    {"complete": True, "lines": [{"occurred_ns": 1, "received_ns": 900_000_000, "bytes": 1}]},
                    {"complete": True, "lines": [{"occurred_ns": 1, "received_ns": 2, "bytes": 1, "part": 3}]},
                    {"complete": True, "lines": [{"occurred_ns": 9, "received_ns": 9, "bytes": 1},
                                                 {"occurred_ns": 1, "received_ns": 1, "bytes": 1}]},
                    {"complete": True, "lines": [{"occurred_ns": True, "received_ns": 1, "bytes": 1}]}):
            block, refs, reasons = ES.make_input(804_000_000, [{"ref": "x", "registration": bad},
                                                               {"ref": "y", "registration": reg(200)}])
            self.assertEqual((block["tasks"][0]["complete"], block["tasks"][0]["events"]), (False, []), bad)
            self.assertEqual(reasons, {"x": "registration_inconsistent"})
        with self.assertRaises(ES.Refused):
            ES.make_input(199_999_999, [{"ref": "x"}, {"ref": "y"}])
        with self.assertRaises(ES.Refused):
            ES.make_input(804_000_000, [{"ref": "x"}, {"ref": "x"}])
        # a task of a snapshot without registered lines (or with an incomplete registration): complete false, no line,
        # the reason kept; nothing is computed from payload_bytes or from the ticks of a template
        rec = RV.snapshot_entry({"seq": 3, "event": "part", "tick": 2, "part": 1, "payload_bytes": 140})
        r = ES.registration_of_task({"records": [rec]})
        self.assertEqual((r["complete"], r["lines"], r["reason"]), (False, [], ES.NO_REGISTRATION))
        r2 = ES.registration_of_task({"records": [rec], "lines": [{"seq": 4, "bytes": 300, "occurred_ns": 5,
                                                                   "received_ns": 6}],
                                      "lines_complete": False, "lines_reason": "no_block_clock"})
        self.assertEqual((r2["complete"], r2["lines"], r2["reason"]), (False, [], "no_block_clock"))
        block, refs, reasons = ES.make_input(850_000_000, [{"ref": "x", "registration": r},
                                                           {"ref": "y", "registration": r2}])
        self.assertEqual([(t["complete"], t["events"]) for t in block["tasks"]], [(False, [])] * 2)
        self.assertEqual(reasons, {"x": ES.NO_REGISTRATION, "y": "no_block_clock"})
        self.assertEqual(set(json.loads(ES.input_line(block))), {"session", "until_ns", "tasks"})

    def run_standin(self, name, elapsed=1000, ready=5.0, reply=5.0):
        tasks = [{"ref": K[0], "registration": reg(200, 600)}, {"ref": K[1], "registration": reg(100, 600)}]
        t0 = time.monotonic()
        res = ES.estimate_block(self.dir, sys.executable, 850_000_000, tasks, elapsed_ns_of=lambda: elapsed,
                                ready_timeout_s=ready, reply_timeout_s=reply, program=self.dir / f"{name}.py",
                                at_use=standin_at_use)
        self.assertIsNotNone(res["returncode"], "the process of the estimator ended")
        return res, time.monotonic() - t0

    def test_absent_overdue_and_ambiguous_replies_give_the_label_none(self):
        cases = {"no_ready": "estimator_not_ready_in_time", "bad_ready": "estimator_ended_or_bad_ready_line",
                 "ended": "estimator_ended_without_a_reply",
                 "slow": "estimator_reply_overdue", "garbage": "estimator_reply_not_json",
                 "invalid_record": "invalid_record", "wrong_session": "reply_names_another_session_or_snapshot",
                 "repeated": "reply_tasks_differ_from_the_input"}
        for name, reason in cases.items():
            res, took = self.run_standin(name, ready=1.5, reply=1.5)
            self.assertLess(took, 15, name)
            self.assertEqual({k: (v["label"], v["reason"], v["phase"]) for k, v in res["labels"].items()},
                             {k: (None, reason, None) for k in K}, name)
            # the label 'нет': phase_rule gives no_change at any load
            for v in res["labels"].values():
                self.assertEqual(LP.decide("phase_rule", 900, v["phase"]), "no_change")
        # overdue at use: the age bound of 250 ms (the rule of at_use); the reply of the stand-in names a label for every
        # task, yet the label and the phase come from the rule of use only: None, and Ф gives no_change
        res, _ = self.run_standin("good", elapsed=200_000_000)
        self.assertEqual({k: (v["label"], v["reason"], v["phase"]) for k, v in res["labels"].items()},
                         {k: (None, "expired", None) for k in K})
        for v in res["labels"].values():
            self.assertEqual(LP.decide("phase_rule", 900, v["phase"]), "no_change")
        res, _ = self.run_standin("good", elapsed=199_999_999)
        self.assertEqual(sorted(v["label"] for v in res["labels"].values()), ["active", "quiet"])
        self.assertEqual(res["status"], "ok")
        # at_use refusing the reply (ambiguity): the label 'нет' for both tasks

        def refusing(block, reply, elapsed):
            raise ValueError("invalid prefix")
        tasks = [{"ref": K[0], "registration": reg(200)}, {"ref": K[1], "registration": reg(300)}]
        res = ES.estimate_block(self.dir, sys.executable, 850_000_000, tasks, elapsed_ns_of=lambda: 0,
                                program=self.dir / "good.py", at_use=refusing)
        self.assertEqual({v["reason"] for v in res["labels"].values()}, {"invalid_reply"})
        # without the rule of use no label is taken
        res = ES.estimate_block(self.dir, sys.executable, 850_000_000, tasks, elapsed_ns_of=lambda: 0,
                                program=self.dir / "good.py", at_use=None)
        self.assertEqual({v["label"] for v in res["labels"].values()}, {None})

    def test_a_copy_that_differs_is_not_run(self):
        res = ES.estimate_block(self.dir, sys.executable, 850_000_000,
                                [{"ref": "x", "registration": reg(200)}, {"ref": "y", "registration": reg(300)}],
                                lambda: 0)
        self.assertEqual(res["status"], "copy_differs")
        self.assertEqual({v["reason"] for v in res["labels"].values()}, {"estimator_copy_differs"})
        self.assertNotIn("returncode", res)          # no process was started

    def test_the_frozen_closure_of_the_estimator(self):
        fc = ES.frozen_closure()
        self.assertEqual(len(fc), 71)
        freeze = {e["path"]: e for e in json.loads((PILOT / "freeze76.json").read_text(encoding="utf-8"))["entries"]}
        self.assertTrue(all(freeze[p]["sha256"] == s and freeze[p]["rev"] == "5c6c7516" for s, p in fc))
        self.assertNotIn("analyses/article_chain_20261221/recipient_controls55/wire56.py", {p for _, p in fc})
        with mock.patch.object(ES, "MANIFEST", self.dir / "m.txt"):
            (self.dir / "m.txt").write_text(f"{'0' * 64}  {ES.LIVE96}\n", encoding="utf-8")
            with self.assertRaises(ES.Refused):
                ES.frozen_closure()


@unittest.skipUnless(HAS_MAIN132, SKIP_MAIN132)
class RealEstimator38c(unittest.TestCase):
    """pilot132.py of Codex as a separate process in a copy of the frozen files, on synthetic inputs only."""

    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.copy = Path(cls.td.name) / "copy"
        root = Path(MAIN132)
        cls.manifest = ES.prepare_copy(root, root / ES.PILOT132, cls.copy)

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def test_the_two_calls_of_pilot132_md(self):
        """PILOT132.md, 'Проверка до опыта': snapshot at 804 ms, lines of 128 bytes; q0 and q0; q0 and all six."""
        for second, want in (((100, 200, 600), ("quiet", "quiet")), ((100, 200, 300, 500), ("quiet", None))):
            tasks = [{"ref": "first", "registration": reg(200, 600)}, {"ref": "second", "registration": reg(*second)}]
            res = ES.estimate_block(self.copy, sys.executable, 804_000_000, tasks, elapsed_ns_of=lambda: 1000)
            self.assertEqual(res["status"], "ok")
            self.assertEqual((res["labels"]["first"]["label"], res["labels"]["second"]["label"]), want)
            self.assertEqual(res["returncode"], 0)
            if want[1] is None:
                row = next(r for r in res["reply"]["tasks"] if r["label"] is None)
                self.assertEqual(row["possible"], [0, 1, 2, 3, 4, 5])
        self.assertTrue(ES.verify_copy(self.copy)["ok"])

    def test_age_at_use_and_the_snapshot_of_3_8(self):
        tasks = [{"ref": "first", "registration": reg(200, 600)}, {"ref": "second", "registration": reg(100, 200, 600)}]
        res = ES.estimate_block(self.copy, sys.executable, 804_000_000, tasks, elapsed_ns_of=lambda: 246_000_000)
        self.assertEqual({(v["label"], v["reason"], v["phase"]) for v in res["labels"].values()},
                         {(None, "expired", None)})
        self.assertEqual({LP.decide("phase_rule", 900, v["phase"]) for v in res["labels"].values()}, {"no_change"})
        self.assertEqual({v["age_bound_ns"] for v in res["labels"].values()}, {250_000_000})
        res = ES.estimate_block(self.copy, sys.executable, 804_000_000, tasks, elapsed_ns_of=lambda: 245_999_999)
        self.assertEqual({v["label"] for v in res["labels"].values()}, {"quiet"})
        snap = ES.registration_of_task({"records": []})
        res = ES.estimate_block(self.copy, sys.executable, 850_000_000, [{"ref": "A", "registration": snap},
                                                                        {"ref": "B", "registration": snap}],
                                elapsed_ns_of=lambda: 1000)
        self.assertEqual({(v["label"], v["phase"]) for v in res["labels"].values()}, {(None, None)})
        self.assertTrue(all(v["reason"].startswith("missing_source") for v in res["labels"].values()))
        self.assertEqual({LP.decide("phase_rule", 900, v["phase"]) for v in res["labels"].values()}, {"no_change"})
        # the stand-in reply of the bridge tests is accepted by the real rule of use too
        at_use = ES.load_at_use(self.copy)
        block, refs, _ = ES.make_input(850_000_000, tasks)
        r = 850_000_000 // ES.REQUEST_NS * ES.REQUEST_NS
        reply = {"session": block["session"], "until_ns": 850_000_000, "tasks": [
            {"task": t["task"], "request_ns": r, "reason": "immediate", "possible": [3 if i == 0 else 0],
             "label": "active" if i == 0 else "quiet"} for i, t in enumerate(block["tasks"])]}
        got = ES.labels_at_use(block, refs, reply, 1000, at_use)
        self.assertEqual(sorted(v["label"] for v in got.values()), ["active", "quiet"])

    def test_the_closure_of_pilot132_is_the_frozen_closure(self):
        root = Path(MAIN132)
        tree = ES.check_tree(root, root / ES.PILOT132)
        self.assertTrue(tree["ok"], tree)
        block, _, _ = ES.make_input(804_000_000, [{"ref": "x", "registration": reg(200, 600)},
                                                   {"ref": "y", "registration": reg(100, 200, 600)}])
        cl = ES.closure_of_copy(self.copy, sys.executable, ES.input_line(block))
        self.assertEqual((cl["ok"], cl["opened"], cl["opened_outside_the_frozen_closure"], cl["frozen_not_opened"],
                          cl["program_opened"]), (True, 72, [], [], True), cl)
        self.assertTrue(ES.verify_copy(self.copy)["ok"])


# ====================================================================== the table of expectations

class Expected38c(unittest.TestCase):
    def test_the_table_of_pilot76_section_4(self):
        t = EXP.table()
        s2 = t["stages"]["2"]["cells"]
        self.assertEqual({c: (x["b_state"], x["rate"]) for c, x in s2.items()},
                         {c: (b, r) for c, b, r in PL.CELLS})
        # high, running: К nothing; П A and B, B stopped, one 410 of A; Ф (correct label) B only
        x = s2["c2"]["modes"]
        self.assertEqual([(x[m]["rotation_A"], x[m]["rotation_B"], x[m]["B_outcome"], x[m]["A_refusals_410"])
                          for m in "KPF"],
                         [(False, False, "delivered", 0), (True, True, "not_delivered_confirmed", 1),
                          (False, True, "not_delivered_confirmed", 0)])
        self.assertEqual(s2["c4"]["modes"]["P"]["B_outcome"], "delivered")
        self.assertEqual(s2["c2"]["pairs"]["P-F"]["B_outcome"]["zero_kind"], "zero_only_with_correct_label")
        self.assertEqual(s2["c2"]["pairs"]["K-F"]["A_loss"]["zero_kind"], "zero_only_with_correct_label")
        self.assertEqual(s2["c4"]["pairs"]["K-F"]["A_loss"]["zero_kind"], "zero_only_with_correct_label")
        zk = t["zero_kinds_stage_2"]
        self.assertEqual((len(zk["zero_by_construction"]), len(zk["zero_only_with_correct_label"]),
                          len(zk["difference"])), (27, 3, 6))
        # stage 1: Д is phase_rule with the reference; its zeros of kind (ii) hold with the reference
        s1 = t["stages"]["1"]["cells"]
        self.assertEqual(s1["c2"]["pairs"]["P-D"]["B_outcome"]["zero_kind"], "zero_with_the_reference_label")
        self.assertEqual(s1["c2"]["modes"]["D"], s2["c2"]["modes"]["F"])
        # the statements of message 78 hold on the table; zero price makes П and Ф equal everywhere
        self.assertTrue(t["statements_message_78"]["price_zero"]["holds_on_the_table"])
        self.assertTrue(t["statements_message_78"]["price_declared"]["holds_on_the_table"])
        self.assertEqual(t["checks"]["price_declared_A_loss_cells"], ["c2", "c4"])
        self.assertTrue(all(v == "no_difference" for c in s2.values()
                            for v in c["price_zero"]["pairs"]["P-F"].values()))
        self.assertEqual((t["label_errors_stage_2"]["P_F_differ_B_outcome_or_A_loss"],
                          t["label_errors_stage_2"]["P_F_differ_B_outcome"],
                          t["label_errors_stage_2"]["P_F_differ_A_loss"]), (14, 6, 12))

    def test_the_stored_table_and_its_sources(self):
        js, md = EXP.texts()
        self.assertEqual((STAND / "expected_v38.json").read_bytes(), js.encode("utf-8"))
        self.assertEqual((STAND / "expected_v38.md").read_bytes(), md.encode("utf-8"))
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        bad = Path(td.name) / EXP.ENUM.name
        bad.write_bytes(EXP.ENUM.read_bytes().replace(b'"threshold_permille": 500', b'"threshold_permille": 501'))
        with mock.patch.object(EXP, "ENUM", bad):
            with self.assertRaises(EXP.Refused):
                EXP.table()


# ====================================================================== the addenda

class Addendum38c(unittest.TestCase):
    """The first addendum (addendum76.json, ADDENDUM76.md; addendum_v38) is an accepted record (Codex message 80): its
    sums are recomputed from its entries, and an entry of the branch has the bytes of the working copy unless the
    second addendum replaces it, and then the bytes the second addendum names as replaced.  The second addendum
    (addendum76_2.json, ADDENDUM76_2.md; addendum2_v38) is recomputed byte for byte, closure and counts included."""

    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PILOT / "addendum76.json").read_text(encoding="utf-8"))
        cls.doc2 = json.loads((PILOT / "addendum76_2.json").read_text(encoding="utf-8"))

    def test_sums_of_the_entries_and_of_the_addendum(self):
        doc, doc2 = self.doc, self.doc2
        self.assertEqual(len(doc["entries"]), doc["files"])
        self.assertEqual(ADD.list_sha(doc["entries"]), doc["addendum_sha256"])
        self.assertEqual(doc["addendum_sha256"], ADD2.FIRST_SHA256)
        for g, v in doc["groups"].items():
            self.assertEqual(ADD.list_sha([e for e in doc["entries"] if e["group"] == g]), v["list_sha256"], g)
            self.assertEqual(sum(e["group"] == g for e in doc["entries"]), v["files"], g)
        frozen = json.loads((PILOT / "freeze76.json").read_text(encoding="utf-8"))
        self.assertEqual(ADD.list_sha(frozen["entries"]), doc["main_list"]["list_sha256"])
        self.assertEqual(doc["main_list"]["list_sha256"], frozen["list_sha256"])
        self.assertFalse({e["path"] for e in doc["entries"]} & {e["path"] for e in frozen["entries"]})
        self.assertFalse({e["path"] for e in doc2["entries"]} & {e["path"] for e in frozen["entries"]})
        # an entry of the first addendum has the bytes of the working copy, or, when the second addendum replaces it,
        # the bytes the second addendum names as replaced (and the working copy has the bytes of the second)
        now = {e["path"]: e for e in ADD.entries()}
        second = {e["path"]: e for e in doc2["entries"]}
        replaced = {p: e["replaces"] for p, e in second.items() if e["replaces"] is not None}
        self.assertTrue(replaced)
        for e in doc["entries"]:
            if e["path"] in replaced:
                self.assertEqual({"sha256": e["sha256"], "bytes": e["bytes"]}, replaced[e["path"]], e["path"])
                self.assertEqual((now[e["path"]]["sha256"], now[e["path"]]["bytes"], now[e["path"]]["group"]),
                                 (second[e["path"]]["sha256"], second[e["path"]]["bytes"], e["group"]), e["path"])
            else:
                self.assertEqual(e, now[e["path"]], e["path"])
        # every file of 3.8 in stand/ and tests/ is an entry of the first addendum or a new file of the second
        v38 = {f"{ADD.CV}stand/{p.name}" for p in STAND.glob("*_v38*")} | {f"{ADD.CV}tests/{p.name}"
                                                                           for p in TESTS.glob("test_stand_v38*.py")}
        self.assertEqual(v38, {e["path"] for e in doc["entries"] if e["source"] == "branch"}
                         | {p for p, e in second.items() if e["replaces"] is None})
        # one declared seed for both stages (stage 2 on the same plan); the number of the earlier proposal is gone
        self.assertEqual((doc["seeds"]["declared_seed"], doc["seeds"]["stages"]), (2026122501, [1, 2]))
        self.assertEqual(doc["seeds"]["declared_seed"], PL.DECLARED_SEED)
        md = (PILOT / "ADDENDUM76.md").read_text(encoding="utf-8")
        for s in [doc["addendum_sha256"], doc["main_list"]["list_sha256"], "2026122501"] + [
                v["list_sha256"] for v in doc["groups"].values()]:
            self.assertIn(s, md)
        old = "20261225" + "02"
        self.assertNotIn(old, md)
        self.assertNotIn(old, json.dumps(doc))
        self.assertNotIn(old, (STAND / "plan_v38.py").read_text(encoding="utf-8"))
        ef = doc["parameters_before_the_trial_run"]["expected_forecasts"]
        self.assertEqual({k: (v["side"], v["interval_off_the_threshold"]) for k, v in ef.items()},
                         {"low": ("low", True), "high": ("high", True)})

    def test_the_first_addendum_record_of_the_closure(self):
        """The closure recorded in the first addendum (not recomputed: some of its files are replaced): closed; the
        roots of run time node_v3.py (run by as_v38.py with runpy) and meter_v3.py (imported by node_v3 for the role
        meter) open only files of the main list with the same bytes; no root of run time opens a file that the second
        addendum replaces."""
        cl = self.doc["closure"]
        self.assertTrue(cl["closed"], {k: cl[k] for k in ("frozen_differs", "other", "v38_differs", "root_errors")})
        self.assertEqual(cl["files"][ADD.CV + "stand/evaluate_v3.py"]["class"], "frozen")
        rt = cl["runtime_roots"]
        self.assertEqual(sorted(rt), [ADD.CV + "stand/meter_v3.py", ADD.CV + "stand/node_v3.py"])
        replaced = {e["path"] for e in self.doc2["entries"] if e["replaces"] is not None}
        for x in rt.values():
            self.assertTrue(x["files"])
            self.assertEqual({cl["files"][f]["class"] for f in x["files"]}, {"frozen"})
            self.assertFalse(set(x["files"]) & replaced)
        self.assertIn(ADD.CV + "stand/node_v3.py", rt[ADD.CV + "stand/node_v3.py"]["files"])

    def test_the_second_addendum_is_recomputed_closure_included(self):
        js, md = ADD2.texts()
        self.assertEqual((PILOT / "addendum76_2.json").read_bytes(), js.encode("utf-8"))
        self.assertEqual((PILOT / "ADDENDUM76_2.md").read_bytes(), md.encode("utf-8"))
        doc2 = json.loads(js)
        self.assertEqual((doc2["addendum2_sha256"], doc2["files"]), (ADD.list_sha(doc2["entries"]),
                                                                     len(doc2["entries"])))
        for g, v in doc2["groups"].items():
            self.assertEqual(ADD.list_sha([e for e in doc2["entries"] if e["group"] == g]), v["list_sha256"], g)
        self.assertEqual((doc2["first_addendum"]["addendum_sha256"], doc2["main_list"]["list_sha256"]),
                         (ADD2.FIRST_SHA256, ADD.MAIN_LIST_SHA256))
        cl = doc2["closure"]
        self.assertTrue(cl["closed"], {k: cl[k] for k in ("v38_differs", "frozen_differs", "other", "root_errors")})
        # the roots: every Python entry of the second addendum and every root of the first whose recorded closure
        # opened a changed file (each of them is itself an entry of the second addendum)
        py = {e["path"] for e in doc2["entries"] if e["path"].endswith(".py")}
        affected = {r for r, f in self.doc["closure"]["roots"].items()
                    if set(f) & {e["path"] for e in doc2["entries"] if e["replaces"] is not None}}
        self.assertEqual(set(cl["roots_of_the_first_addendum_affected"]), affected)
        self.assertEqual(set(cl["roots"]), py | affected)
        self.assertLessEqual(affected, py)
        self.assertEqual((cl["runtime_roots_affected"], cl["runtime_roots"]), ([], {}))
        for path, cls in (("stand/evaluate_v38.py", "v38_2"), ("stand/addendum2_v38.py", "v38_2"),
                          ("stand/sidecheck_v38.py", "v38"), ("stand/addendum_v38.py", "v38"),
                          ("stand/evaluate_v3.py", "frozen")):
            self.assertEqual(cl["files"][ADD.CV + path]["class"], cls, path)
        # the lines of the tasks of the trial run of stage 1 (Codex messages 82, 83): the counts of message 82
        lc = doc2["stage2"]["line_counts"]
        self.assertTrue(lc["same_as_codex_82"])
        self.assertTrue(lc["archive"]["plan_is_the_published_plan_of_stage_1"])
        self.assertEqual(lc["rule_five_lines_active"]["agrees_with_the_reference"], lc["rule_five_lines_active"]["of"])
        self.assertEqual((lc["tasks"], sum(x["tasks"] for x in lc["groups"].values())), (2 * lc["blocks"],
                                                                                        lc["tasks"]))
        # stage 2: the plan of stage 1 with the declared seed, generated by plan_v38.py of the first addendum (not
        # changed), its parameters those of the first addendum; the plan of stage 2 the same way with --stage 2
        s2 = doc2["stage2"]
        self.assertEqual((s2["plan_of_stage_1"]["stage"], s2["plan_of_stage_1"]["seed"]), (1, PL.DECLARED_SEED))
        self.assertEqual((s2["plan_program"]["unchanged"], s2["plan_program"]["generated_the_plan_of_stage_1"],
                          s2["arguments_as_in_the_first_addendum"]), (True, True, True))
        self.assertIn(f"--seed {PL.DECLARED_SEED} --stage 2 {s2['plan_arguments']} --out", s2["order"][1])
        self.assertIn("--run-kind trial --estimator-root", s2["order"][2])
        for s in [doc2["addendum2_sha256"], ADD2.FIRST_SHA256, ADD.MAIN_LIST_SHA256, lc["archive"]["sha256"],
                  doc2["stage2"]["plan_of_stage_1"]["sha256"]] + [
                v["list_sha256"] for v in doc2["groups"].values()] + [e["sha256"] for e in doc2["entries"]] + [
                e["replaces"]["sha256"] for e in doc2["entries"] if e["replaces"] is not None]:
            self.assertIn(s, md)
        self.assertEqual(list(STAND.glob("__pycache__")), [])

    def test_the_second_addendum_names_every_change(self):
        """addendum2_v38 refuses a changed file it does not list, a listed change whose bytes are those of the first
        addendum, a file of 3.8 in neither addendum, a new file that is an entry of the main list, a test it names
        that its file does not define, and a first addendum that is not the accepted one (the lists of the program
        are patched; no file is written)."""
        first = ADD2.first_record()
        self.assertEqual({e["path"] for e in ADD2.entries(first)},
                         {ADD.CV + p for p in list(ADD2.CHANGES) + list(ADD2.NEW)})
        for rel in ADD2.CHANGES:
            with mock.patch.dict(ADD2.CHANGES):
                del ADD2.CHANGES[rel]
                with self.assertRaisesRegex(ADD2.Refused, "not listed as changed"):
                    ADD2.entries(first)
        with mock.patch.dict(ADD2.CHANGES, {"stand/sidecheck_v38.py": {"findings": [2], "why": "", "tests": []}}):
            with self.assertRaisesRegex(ADD2.Refused, "bytes are those of the first addendum"):
                ADD2.entries(first)
        with mock.patch.dict(ADD2.NEW):
            del ADD2.NEW["stand/addendum2_v38.py"]
            with self.assertRaisesRegex(ADD2.Refused, "in neither addendum"):
                ADD2.entries(first)
        with mock.patch.dict(ADD2.NEW, {"stand/loop_v35.py": {"group": "addendum2_record", "why": "", "tests": []}}):
            with self.assertRaisesRegex(ADD2.Refused, "an entry of freeze76.json"):
                ADD2.entries(first)
        x = ADD2.CHANGES["stand/evaluate_v38.py"]
        with mock.patch.dict(x, {"tests": x["tests"] + ["tests/test_stand_v38d.py::Stage2Binding38d.test_none"]}):
            with self.assertRaisesRegex(ADD2.Refused, "is not defined in its file"):
                ADD2.entries(first)
        with mock.patch.object(ADD2, "FIRST_SHA256", "0" * 64):
            with self.assertRaisesRegex(ADD2.Refused, "not the accepted first addendum"):
                ADD2.first_record()

    @unittest.skipUnless(HAS_MAIN132, SKIP_MAIN132)
    def test_the_files_of_codex_in_main(self):
        self.assertEqual(set(ADD.check_main132(Path(MAIN132)).values()), {True})


# ====================================================================== files

class Files38c(unittest.TestCase):
    def test_new_files_only_no_machine_paths_no_forbidden_words(self):
        marks = ["claude" + "-checks", "C:" + "/Users", "F:" + "/claude", "C:" + "\\Users", "F:" + "\\claude"]
        frozen = {e["path"] for e in json.loads((PILOT / "freeze76.json").read_text(encoding="utf-8"))["entries"]}
        texts = {name: (STAND / name).read_text(encoding="utf-8") for name in NEW_FILES}
        texts["test_stand_v38c.py"] = Path(__file__).read_text(encoding="utf-8")
        for name in ("addendum76.json", "ADDENDUM76.md", "addendum76_2.json", "ADDENDUM76_2.md"):
            texts[name] = (PILOT / name).read_text(encoding="utf-8")
        texts["README_v38.md"] = (STAND / "README_v38.md").read_text(encoding="utf-8")
        for name, text in texts.items():
            self.assertFalse(any(f.endswith("/" + name) for f in frozen), name)
            for m in marks:
                self.assertNotIn(m, text, name)
            low = text.lower()
            for w in T2.WORDS:
                self.assertNotIn(w, low, (name, w))
        self.assertEqual(SC.FORMAT, "stand-v3.4")
        self.assertEqual([p for p in STAND.glob("__pycache__")], [])

    def test_the_recount_uses_the_frozen_programs_unchanged(self):
        import evaluate_v3 as E
        import final73 as F73
        self.assertEqual(hashlib.sha256(Path(E.__file__).read_bytes()).hexdigest(), AD.BASE_SHA256)
        self.assertIs(EV.M38F._F73, F73.H)
        self.assertEqual(EV.M38F.FORMATS[-1], "stand-v3.8")
        self.assertEqual(F73.M36.FORMATS[-1], "stand-v3.6")       # restored after every recount
        self.assertEqual([n for _, _, n in F73.SUBST73], [1, 1, 1])


if __name__ == "__main__":
    unittest.main()
