"""stand/ format stand-v3.8, stage 2, part 3 of pilot 76 (the decisions of 25.12.2026 for the addendum of message 34;
Codex message 78; PILOT132.md, items 1-6): the registration of the incoming lines at the recipient and the input of
the estimator built from it, the bridge in the controller (prepare before the block, ask after observe, the age from
the sending of observe), the frame of the plan in the recount (denominators), the rejects of the nodes by their
position between cuts, the CPU time of the delivery service, the duration of recovery of A, the summary per cell and
mode, the side check of the packages from the evidence, negative cases of the recount on altered copies of a live
triple, one declared seed for both stages.  The fixes of the review of part 3 (11 findings and the record go_sent):
the comparison with the table of expectations by the expected category (true / false / not determined), the trial view
over every planned task, the triples with unknown side or labels apart, the binding of the package to its observe and
of the phase inputs of the shadow decisions, the order of the bridge and of the block start signal before GO, the age
at use against the exchange with the estimator, the row 'errors' with the journals of the closed table, the side check
in the frame of the plan, the CPU time of the first block from the start reading, the shared live evidence forgotten
with its directory.  The fixes of the recheck of part 3 (the second addendum, pilot76/ADDENDUM76_2.md): a stage-2 block
without the bridge is accepted only in a run of kind test; tests of the side check against a run of another plan, of a
go_sent of an undeclared task, and of a repeated journal of a client or of the background client.

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_stand_v38d -v
    CV_MAIN132_ROOT=<checkout of main at 470724aa or later> python -X utf8 -B -m unittest tests.test_stand_v38d -v

Registration38d serves recipient_v38 in this process (serve_lines on 127.0.0.1, journal in a temporary directory).
Bridge38d runs stand-ins of the estimator (small programs written into a temporary directory) as separate processes
(python -I -B); with CV_MAIN132_ROOT it also runs pilot132.py of Codex in a copy of the frozen files on synthetic
inputs (otherwise skipped: a skip is not a pass).  Controller38d runs the controller in this process against stand-ins
served in this process.  The live classes share one run of the coordinator per stage (separate processes, a temporary
directory): triple 1 of a synthetic plan of two triples of a test seed, the other triple not run (stage 2: a test run
without the bridge); the recount runs on it and on altered copies of it.  LiveStage2Estimator38d (only with
CV_MAIN132_ROOT) runs one triple of stage 2 with the bridge to pilot132.py.  Every process ends; a skip (127.0.0.1
cannot be bound) is not a pass.  The declared seed of the pilot is never used; no trial or main run of the pilot is
started.
Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт.
"""
import contextlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
TESTS = Path(__file__).resolve().parent
STAND = TESTS.parent / "stand"
PILOT = TESTS.parent / "pilot76"
for p in (STAND, STAND / "final73", STAND / "final74", STAND / "final75", TESTS):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import adapter_v38 as AD  # noqa: E402
import controller_v38 as CT  # noqa: E402
import estimator_v38 as ES  # noqa: E402
import evaluate_v38 as EV  # noqa: E402
import evaluate_v3 as E  # noqa: E402
import executor_v38 as EX  # noqa: E402
import loop_v35 as LP  # noqa: E402
import plan_v38 as PL  # noqa: E402
import recipient_v38 as RV  # noqa: E402
import sidecheck_v38 as SC38  # noqa: E402
import stand_common_v3 as SC  # noqa: E402
import test_stand_v38 as T1  # noqa: E402  (PY, ENV, LIVE, SKIP_LIVE, Format38, records, one, send, plan, package)
import test_stand_v38b as T2  # noqa: E402  (params, serve, rec, WORDS)
import test_stand_v38c as T3  # noqa: E402  (STANDINS, standin_at_use, reg, HAS_MAIN132, MAIN132)

MODE = T1.MODE
PY = T1.PY
ENV = T1.ENV
NEW_FILES = ("recipient_v38.py", "adapter_v38.py", "service_v38.py", "sidecheck_v38.py", "estimator_v38.py",
             "controller_v38.py", "coordinator_v38.py", "evaluate_v38.py", "plan_v38.py", "addendum_v38.py",
             "addendum2_v38.py", "expected_v38.py", "README_v38.md")


def uid():
    return T1.uid()


def records(path) -> list:
    return T1.records(path)


def line_bytes(msg) -> int:
    """The bytes stand_common_v3.call sends for one message: the compact JSON, LF included."""
    return len((SC.dumps_line(msg) + "\n").encode("utf-8"))


def frac(n, d) -> dict:
    return {"numerator": n, "denominator": d}


REPLY_DELAY_S = 0.12
# the stand-in 'good' of test_stand_v38c answering REPLY_DELAY_S after its input line
DELAYED = T3.STANDINS["good"].replace("b = json.loads(sys.stdin.buffer.readline())\n",
                                      "b = json.loads(sys.stdin.buffer.readline())\nimport time\n"
                                      f"time.sleep({REPLY_DELAY_S})\n", 1)
assert DELAYED != T3.STANDINS["good"]


# ====================================================================== the registration of the incoming lines

@unittest.skipUnless(T1.LIVE, T1.SKIP_LIVE)
class Registration38d(T1.Format38, unittest.TestCase):
    """recipient_v38 served by serve_lines in this process: the line records, the snapshot and the input."""

    def setUp(self):
        super().setUp()
        self.node = RV.Recipient(self.dir, MODE, label=SC.LOOPBACK_LABEL)
        with contextlib.redirect_stdout(io.StringIO()):
            self.server = RV.serve_lines((SC.LOCAL_HOST, 0), self.node, on_ready=self.node.open_journal)
        th = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()
        self.addCleanup(self.node.j.finish, reason="stop")
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.addr = (SC.LOCAL_HOST, self.server.server_address[1])
        self.run_id, self.blk, sess = uid(), uid(), uid()
        self.A, self.B = T1.task_ids(self.run_id, self.blk, sess), T1.task_ids(self.run_id, self.blk, sess)
        self.lease = {"A": uid(), "B": uid()}
        for s, ids in (("A", self.A), ("B", self.B)):
            self.assertEqual(self.call({"type": "open", **ids, "operation_type": "deliver-3-parts",
                                        "lease": self.lease[s]})["status"], 200)

    def call(self, msg):
        return SC.call(self.addr, msg)

    def raw(self, data: bytes) -> bytes:
        """One connection: the bytes as given (no LF added), the write side closed, the reply read to its end."""
        with socket.create_connection(self.addr, timeout=5) as s:
            s.sendall(data)
            s.shutdown(socket.SHUT_WR)
            out = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    return out
                out += chunk

    def journal(self):
        return records(T1.one(self.dir, "recipient-*.jsonl"))

    def clock_start(self):
        r = self.call(RV.make_clock_start(self.run_id, self.blk, uid()))
        self.assertEqual(r["status"], 200)
        return r

    def attempt(self, ids, part, tick, lease):
        return {"type": "attempt", **ids, "tick": tick, "part": part, "lease": lease, "payload": f"p{part}"}

    def observe(self):
        r = self.call(RV.make_observe(self.run_id, self.blk, uid()))
        self.assertEqual(r["status"], 200)
        return r

    def assert_recomputed(self, r):
        recs = self.journal()
        self.assertEqual([x for x in recs if E.schema_problem(x, AD.SCHEMA_V38)], [])
        obs = next(x for x in recs if x["event"] == "observe" and x["observe_id"] == r["observe_id"])
        self.assertEqual((obs["tasks"], obs["line_clock"]), (r["tasks"], r["line_clock"]))
        self.assertEqual(AD.snapshot_of(recs, self.run_id, self.blk, obs["seq"]), r["tasks"])
        chk = next(x for x in AD.observe_check(recs) if x["observe_id"] == r["observe_id"])
        self.assertEqual((chk["matches_journal"], chk["digest_ok"], chk["line_clock_ok"]), (True, True, True))
        return recs

    def test_lines_of_a_task_are_registered(self):
        """Every incoming line of a task after the block start signal: a line record with the bytes read (LF
        included), the end of the line and its registration in ns from the origin; the snapshot carries them in the
        order of registration, complete, with the moment of the snapshot after every registration."""
        start = self.clock_start()
        sent = {"A": [], "B": []}

        def go(side, msg):
            reply = self.call(msg)
            sent[side].append((line_bytes(msg), reply["ack_seq"]))
            return reply

        go("B", {"type": "probe", **self.B, "part": 1, "probe_id": f"{self.B['task']}:1"})
        go("A", self.attempt(self.A, 1, 2, self.lease["A"]))
        go("B", self.attempt(self.B, 1, 2, self.lease["B"]))
        self.assertEqual(go("A", self.attempt(self.A, 2, 6, uid()))["status"], 410)       # an old lease
        new = go("A", {"type": "renew", **self.A, "tick": 6})["lease"]
        go("A", self.attempt(self.A, 2, 6, new))
        r = self.observe()
        recs = self.assert_recomputed(r)
        by_seq = {x["seq"]: x for x in recs}
        tasks = {t["task"]: t for t in r["tasks"]}
        a, b = tasks[self.A["task"]], tasks[self.B["task"]]
        self.assertEqual([t["task"] for t in r["tasks"]], [self.A["task"], self.B["task"]])   # order of the opens
        until = r["line_clock"]["until_ns"]
        self.assertEqual(r["line_clock"]["start_seq"], start["clock_start_seq"])
        for t, n in ((a, 4), (b, 2)):
            self.assertEqual((t["lines_complete"], t["lines_reason"], len(t["lines"])), (True, None, n))
            last = 0
            for x in t["lines"]:
                self.assertTrue(0 <= x["occurred_ns"] <= x["received_ns"] < until, x)
                # the end of the line is read before its record and its line record are written (with fsync)
                self.assertLess(x["occurred_ns"], x["received_ns"])
                self.assertGreaterEqual(x["received_ns"], last)
                last = x["received_ns"]
                line = by_seq[x["seq"]]
                self.assertEqual((line["event"], line["bound"], line["lf"], line["line_bytes"]),
                                 ("line", True, True, x["bytes"]))
                self.assertEqual(by_seq[line["record_seq"]]["task"], t["task"])
        # the bytes of every line as sent (the compact JSON and its LF), in the order of registration; each line
        # names the record it produced
        for t, side in ((a, "A"), (b, "B")):
            self.assertEqual([x["bytes"] for x in t["lines"]], [n for n, _ in sent[side]])
            self.assertEqual([by_seq[x["seq"]]["record_seq"] for x in t["lines"]], [s for _, s in sent[side]])
        self.assertEqual([by_seq[by_seq[x["seq"]]["record_seq"]]["event"] for x in a["lines"]],
                         ["part", "refusal", "renewal", "part"])
        self.assertEqual([by_seq[by_seq[x["seq"]]["record_seq"]]["event"] for x in b["lines"]], ["probe", "part"])
        # service messages (open, clock_start, observe) are not lines of a task
        self.assertEqual(sum(x["event"] == "line" for x in recs), 6)
        self.assertFalse(any(x["event"] == "line" and not x["bound"] for x in recs))

    def test_the_input_of_the_estimator_from_the_snapshot(self):
        """The input of pilot132.py built from the snapshot holds only the registered sizes and moments of the lines of
        each task (estimator_v38.registration_of_task, until_of), under fresh aliases: no key, task identifier, role,
        command, part number or seq; the label is never restored from the schedule."""
        self.clock_start()
        for msg in ({"type": "probe", **self.B, "part": 1, "probe_id": "x:1"},
                    self.attempt(self.A, 1, 2, self.lease["A"]), self.attempt(self.B, 1, 2, self.lease["B"])):
            self.call(msg)
        time.sleep(0.21)                                  # the snapshot within 200..3000 ms from the origin
        r = self.observe()
        self.assert_recomputed(r)
        tasks = [{"ref": t["task"], "registration": ES.registration_of_task(t)} for t in r["tasks"]]
        until = ES.until_of(r)
        self.assertEqual(until, r["line_clock"]["until_ns"])
        block, refs, reasons = ES.make_input(until, tasks)
        self.assertEqual(reasons, {})
        by_ref = {refs[t["task"]]: t for t in block["tasks"]}
        for t in r["tasks"]:
            row = by_ref[t["task"]]
            self.assertEqual((row["complete"], row["events"]),
                             (True, [{k: x[k] for k in ("occurred_ns", "received_ns", "bytes")} for x in t["lines"]]))
        text = ES.input_line(block).decode("utf-8")
        for word in [self.A[k] for k in self.A] + [self.B[k] for k in self.B] + [
                "regular", "additional", "attempt", "renew", "probe", "part", "seq", "status", "tick", "template",
                "active", "quiet", "reference", "lease"]:
            self.assertNotIn(word, text)
        self.assertEqual(json.loads(text)["until_ns"], until)
        # an incomplete registration is passed as complete false without a line, with its reason
        t0 = dict(r["tasks"][0], lines_complete=False, lines_reason="line_without_lf")
        block, refs, reasons = ES.make_input(until, [{"ref": "x", "registration": ES.registration_of_task(t0)},
                                                     tasks[1]])
        self.assertEqual((block["tasks"][0]["complete"], block["tasks"][0]["events"]), (False, []))
        self.assertEqual(reasons, {"x": "line_without_lf"})

    def test_incomplete_registrations(self):
        """No block start signal; a line of a task before it; an unbound line during the block; a line without LF; a
        handler called without the readings of the server: the registration of the task (or of both tasks) is not
        complete, with the reason; the checker recomputes the same from the journal."""
        self.call(self.attempt(self.A, 1, 2, self.lease["A"]))         # before the clock of the block
        r = self.observe()
        self.assert_recomputed(r)
        self.assertIsNone(r["line_clock"])
        self.assertEqual([(t["lines_complete"], t["lines_reason"]) for t in r["tasks"]],
                         [(False, "no_block_clock")] * 2)
        self.assertEqual([(x["occurred_ns"], x["received_ns"]) for x in r["tasks"][0]["lines"]], [(None, None)])
        self.clock_start()
        r = self.observe()
        self.assert_recomputed(r)
        self.assertEqual([(t["lines_complete"], t["lines_reason"]) for t in r["tasks"]],
                         [(False, "line_before_the_block_clock"), (True, None)])
        # a line without LF: its bytes are read to the end of the connection, the line is registered with lf false
        msg = self.attempt(self.B, 1, 2, self.lease["B"])
        reply = json.loads(self.raw(SC.dumps_line(msg).encode("utf-8")))
        self.assertEqual(reply["status"], 200)
        r = self.observe()
        recs = self.assert_recomputed(r)
        line = [x for x in recs if x["event"] == "line"][-1]
        self.assertEqual((line["lf"], line["line_bytes"], line["task"]), (False, line_bytes(msg) - 1, self.B["task"]))
        self.assertEqual(r["tasks"][1]["lines_reason"], "line_without_lf")
        # an unbound line (an attempt of a task that is not open) during the block: both tasks
        self.call(self.attempt(T1.task_ids(self.run_id, self.blk), 1, 2, uid()))
        r = self.observe()
        self.assert_recomputed(r)
        self.assertEqual({t["lines_reason"] for t in r["tasks"]},
                         {"line_before_the_block_clock", "line_without_lf"})
        # (the first rule that fails is named: A before the clock, B without LF; a new block shows the unbound line)
        blk2 = uid()
        ids2 = {s: T1.task_ids(self.run_id, blk2, uid()) for s in "AB"}
        for s in "AB":
            self.call({"type": "open", **ids2[s], "operation_type": "deliver-3-parts", "lease": self.lease[s]})
        self.call(RV.make_clock_start(self.run_id, blk2, uid()))
        self.call(self.attempt(T1.task_ids(self.run_id, blk2), 1, 2, uid()))     # unbound
        r2 = SC.call(self.addr, RV.make_observe(self.run_id, blk2, uid()))
        self.assertEqual([(t["lines_complete"], t["lines_reason"]) for t in r2["tasks"]],
                         [(False, "unbound_line_during_the_block")] * 2)
        # a line handled without the readings of the server (no line record): continuity cannot be shown
        blk3 = uid()
        ids3 = {s: T1.task_ids(self.run_id, blk3, uid()) for s in "AB"}
        for s in "AB":
            self.call({"type": "open", **ids3[s], "operation_type": "deliver-3-parts", "lease": self.lease[s]})
        self.call(RV.make_clock_start(self.run_id, blk3, uid()))
        T1.send(self.node, self.attempt(ids3["A"], 1, 2, self.lease["A"]))
        r3 = SC.call(self.addr, RV.make_observe(self.run_id, blk3, uid()))
        self.assertEqual([(t["lines_complete"], t["lines_reason"]) for t in r3["tasks"]],
                         [(False, "line_not_registered"), (True, None)])
        recs = self.journal()
        for o in (r2, r3):
            obs = next(x for x in recs if x["event"] == "observe" and x["observe_id"] == o["observe_id"])
            self.assertEqual(AD.snapshot_of(recs, self.run_id, obs["block"], obs["seq"]), o["tasks"])

    def test_the_block_start_signal(self):
        r = self.clock_start()
        again = self.call(RV.make_clock_start(self.run_id, self.blk, uid()))
        self.assertEqual((again["status"], again["error"]), (409, "block clock already started"))
        bad = self.call({**RV.make_clock_start(self.run_id, self.blk, uid()), "extra": 1})
        self.assertEqual((bad["status"], bad["error"]), (400, "clock_start keys"))
        bad = self.call(RV.make_clock_start(self.run_id, "X" * 32, uid()))
        self.assertEqual((bad["status"], bad["error"]), (400, "identifier is not 32 lowercase hex"))
        recs = self.journal()
        cs = [x for x in recs if x["event"] == "clock_start"]
        self.assertEqual([x["seq"] for x in cs], [r["clock_start_seq"]])
        self.assertEqual([x["kind"] for x in recs if x["event"] == "reject"], ["clock_start"] * 3)
        self.assertFalse(any(x["event"] == "line" for x in recs))          # messages of the coordinator
        self.assertEqual([x for x in recs if E.schema_problem(x, AD.SCHEMA_V38)], [])


# ====================================================================== the side check with the registration

class SideCheckRegistration38d(unittest.TestCase):
    def packages(self, a_complete=True, b_complete=True, b_lines=3):
        packages, sides = T1.plan()
        for p in packages:
            for t in p["tasks"]:
                side = sides[t["key"]]
                n = b_lines if side == "B" else 2
                t["lines"] = [{"seq": 100 + i, "bytes": 295 if side == "B" else 598, "occurred_ns": 1000 * i,
                               "received_ns": 1000 * i + 1} for i in range(n)]
                ok = a_complete if side == "A" else b_complete
                t["lines_complete"], t["lines_reason"] = (True, None) if ok else (False, "no_block_clock")
        return packages, sides

    def test_lines_are_behaviour_and_the_registration_is_judged(self):
        """The registered lines (their number, bytes, moments) differ between A and B by behaviour and are not judged;
        the completeness of the registration is a property of the measurement and must not reveal the side."""
        self.assertNotIn("lines", SC38.FIELDS)
        self.assertIn("registration", SC38.FIELDS)
        res = SC38.check(*self.packages())
        self.assertTrue(res["ok"], res["side_predictable_fields"])
        self.assertEqual(res["fields"]["registration"]["table"], {"complete": {"A": 48, "B": 48}})
        res = SC38.check(*self.packages(b_complete=False))
        self.assertFalse(res["ok"])
        self.assertEqual(res["side_predictable_fields"], ["registration"])
        self.assertTrue(res["fields"]["registration"]["fully_separating"])
        # the fields outside behaviour of stage 1 are still judged as before
        res = SC38.check(*T1.plan(a_bytes=344))
        self.assertIn("part_bytes", res["side_predictable_fields"])

    def test_package_from_observe_carries_the_registration(self):
        run, blk = uid(), uid()
        a, b = T1.task_ids(run, blk), T1.task_ids(run, blk)
        lines = [{"seq": 7, "bytes": 300, "occurred_ns": 10, "received_ns": 11}]
        reply = {"clock_id": "recipient-000000000000", "observe_id": uid(), "observe_seq": 9,
                 "snapshot_sha256": "1" * 64, "line_clock": {"start_seq": 2, "until_ns": 800_000_000},
                 "tasks": [{**{k: ids[k] for k in ("session", "task", "operation")}, "records": [],
                            "lines": lines, "lines_complete": n == 3, "lines_reason": None if n == 3 else "x"}
                           for n, ids in ((3, a), (4, b))]}
        pkg = SC38.package_from_observe(run, blk, uid(), reply, {a["task"]: "k" * 32, b["task"]: "m" * 32},
                                        [b["task"], a["task"]])
        self.assertEqual(pkg["observe"]["line_clock"], reply["line_clock"])
        self.assertEqual([(t["lines"], t["lines_complete"], t["lines_reason"]) for t in pkg["tasks"]],
                         [(lines, False, "x"), (lines, True, None)])
        old = {**reply, "tasks": [{k: v for k, v in t.items() if k in ("session", "task", "operation", "records")}
                                  for t in reply["tasks"]]}
        old.pop("line_clock")
        pkg = SC38.package_from_observe(run, blk, uid(), old, {a["task"]: "k" * 32, b["task"]: "m" * 32},
                                        [a["task"], b["task"]])
        self.assertEqual({(t["lines_complete"], t["lines_reason"]) for t in pkg["tasks"]},
                         {(False, SC38.NO_REGISTRATION)})
        self.assertIsNone(pkg["observe"]["line_clock"])


# ====================================================================== the bridge: prepare, ask, finish

def pilot132_like_at_use(block, reply, elapsed_ns):
    """A stand-in with the rule of pilot132.at_use for the tests of the bridge: expired at an age of 250 ms or more,
    missing_source for an incomplete task, otherwise the label of the reply (with the label and phase taken from this
    result, never from the reply itself)."""
    request = block["until_ns"] // ES.REQUEST_NS * ES.REQUEST_NS
    age = block["until_ns"] - request + elapsed_ns
    rows = {r["task"]: r for r in reply["tasks"]}
    out = {}
    for t in block["tasks"]:
        if age >= ES.DUE_NS:
            out[t["task"]] = {"label": None, "reason": "expired", "age_bound_ns": age}
        elif not t["complete"]:
            out[t["task"]] = {"label": None, "reason": "missing_source", "age_bound_ns": age}
        else:
            r = rows[t["task"]]
            out[t["task"]] = {"label": r["label"], "reason": r["reason"], "age_bound_ns": age}
    return out


class Bridge38d(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.dir = Path(self.td.name)
        for name, text in T3.STANDINS.items():
            (self.dir / f"{name}.py").write_text(text, encoding="utf-8", newline="\n")

    def bridge(self, name="good", at_use=pilot132_like_at_use):
        br = ES.Bridge(None, sys.executable, program=self.dir / f"{name}.py", at_use=at_use, ready_timeout_s=5.0,
                       reply_timeout_s=5.0)
        self.addCleanup(br.close_all)
        return br

    def assert_none(self, labels, reason):
        for k, v in labels.items():
            self.assertEqual((v["label"], v["phase"]), (None, None), k)
            self.assertEqual(v["reason"], reason, k)
            self.assertEqual(LP.decide("phase_rule", 900, v["phase"]), "no_change")

    def test_prepare_ask_finish(self):
        br = self.bridge()
        rec = br.prepare("b1")
        self.assertEqual((rec["status"], rec["reason"]), ("ready", None))
        self.assertEqual(rec["program_sha256"], ES.sha((self.dir / "good.py").read_bytes()))
        tasks = [{"ref": "first", "registration": T3.reg(200, 600)}, {"ref": "second", "registration": T3.reg(100)}]
        out = br.ask("b1", 850_000_000, tasks, lambda: 1000)
        self.assertEqual(out["status"], "ok")
        self.assertEqual({k: (v["label"], v["phase"]) for k, v in out["labels"].items()},
                         {"first": ("active", "active"), "second": ("quiet", "quiet")})
        self.assertEqual(LP.decide("phase_rule", 900, out["labels"]["first"]["phase"]), "switch_variant")
        self.assertEqual(out["elapsed_ns"], 1000)
        end = br.finish("b1")
        self.assertEqual((end["returncode"], end["killed"]), (0, False))
        self.assertIsNone(br.finish("b1"))                      # one process per block, ended once

    def test_elapsed_is_required(self):
        """Without the age source (None, a failing source, a negative or non-int value) every label is 'нет' with the
        reason elapsed_unknown, and Ф gives no_change."""
        tasks = [{"ref": "first", "registration": T3.reg(200, 600)}, {"ref": "second", "registration": T3.reg(100)}]
        for source in (None, lambda: -1, lambda: 1.5, lambda: 1 / 0):
            br = self.bridge()
            br.prepare("b1")
            out = br.ask("b1", 850_000_000, tasks, source)
            self.assertEqual((out["status"], out["elapsed_ns"]), ("ok", None))
            self.assert_none(out["labels"], "elapsed_unknown")
            self.assertEqual(br.finish("b1")["returncode"], 0)

    def test_expired_and_missing_source_give_no_label_and_no_change(self):
        """Overdue at use (age >= 250 ms) and an incomplete registration: label None and phase None from the rule of
        use, though the reply of the stand-in names a label for every task; decide('phase_rule', 900, phase) gives
        no_change."""
        tasks = [{"ref": "first", "registration": T3.reg(200, 600)}, {"ref": "second", "registration": T3.reg(100)}]
        br = self.bridge()
        br.prepare("b1")
        out = br.ask("b1", 850_000_000, tasks, lambda: 200_000_000)       # age 50 + 200 ms
        self.assert_none(out["labels"], "expired")
        self.assertEqual({v["age_bound_ns"] for v in out["labels"].values()}, {250_000_000})
        br.finish("b1")
        incomplete = [tasks[0], {"ref": "second", "registration": {"complete": False, "lines": [],
                                                                    "reason": "no_block_clock"}}]
        br.prepare("b2")
        out = br.ask("b2", 850_000_000, incomplete, lambda: 1000)
        self.assert_none({"second": out["labels"]["second"]}, "missing_source (no_block_clock)")
        self.assertEqual((out["labels"]["first"]["label"], out["labels"]["first"]["phase"]), ("active", "active"))
        br.finish("b2")

    def test_absence_overdue_and_a_process_left_from_another_block(self):
        br = self.bridge()
        tasks = [{"ref": "first", "registration": T3.reg(200)}, {"ref": "second", "registration": T3.reg(300)}]
        self.assert_none(br.ask("b0", 850_000_000, tasks, lambda: 0)["labels"], "estimator_not_prepared")
        br.prepare("b1")
        proc = br.procs["b1"]
        br.prepare("b2")                                          # the process of b1 is ended first
        self.assertIsNotNone(proc.p.poll())
        self.assert_none(br.ask("b1", 850_000_000, tasks, lambda: 0)["labels"], "estimator_not_prepared")
        self.assertEqual(br.ask("b2", 850_000_000, tasks, lambda: 0)["status"], "ok")
        br.finish("b2")
        slow = self.bridge("no_ready")
        slow.ready_timeout_s = 1.0
        rec = slow.prepare("b3")
        self.assertEqual((rec["status"], rec["reason"]), ("no_ready", "estimator_not_ready_in_time"))
        self.assert_none(slow.ask("b3", 850_000_000, tasks, lambda: 0)["labels"], "estimator_not_ready_in_time")
        late = self.bridge("slow")
        late.reply_timeout_s = 1.0
        late.prepare("b4")
        out = late.ask("b4", 850_000_000, tasks, lambda: 0)
        self.assert_none(out["labels"], "estimator_reply_overdue")
        self.assertTrue(late.finish("b4")["killed"])
        # a prepared process that got no input (the decision was refused before the estimate) ends at the end of its
        # input, without being killed
        br.prepare("b5")
        t0 = time.monotonic()
        end = br.finish("b5")
        self.assertEqual((end["killed"], end["returncode"] is not None), (False, True))
        self.assertLess(time.monotonic() - t0, 5)

    @unittest.skipUnless(T3.HAS_MAIN132, T3.SKIP_MAIN132)
    def test_expired_and_missing_source_with_pilot132(self):
        """The same with pilot132.py of Codex in a copy of the frozen files and its at_use."""
        copy = self.dir / "copy"
        root = Path(T3.MAIN132)
        ES.prepare_copy(root, root / ES.PILOT132, copy)
        br = ES.Bridge(copy, sys.executable)
        self.addCleanup(br.close_all)
        self.assertEqual(br.describe()["program_sha256"], ES.PILOT132_SHA256)
        tasks = [{"ref": "first", "registration": T3.reg(200, 600)},
                 {"ref": "second", "registration": T3.reg(100, 200, 600)}]
        br.prepare("b1")
        out = br.ask("b1", 804_000_000, tasks, lambda: 246_000_000)      # age 4 + 246 ms
        self.assertEqual(out["status"], "ok")
        self.assert_none(out["labels"], "expired")
        self.assertEqual(br.finish("b1")["returncode"], 0)
        incomplete = [tasks[0], {"ref": "second", "registration": {"complete": False, "lines": [],
                                                                    "reason": "line_without_lf"}}]
        br.prepare("b2")
        out = br.ask("b2", 804_000_000, incomplete, lambda: 1000)
        self.assert_none({"second": out["labels"]["second"]}, "missing_source (line_without_lf)")
        self.assertEqual(out["labels"]["first"]["label"], "quiet")
        self.assertEqual(br.finish("b2")["returncode"], 0)
        br.prepare("b3")
        out = br.ask("b3", 804_000_000, tasks, None)
        self.assert_none(out["labels"], "elapsed_unknown")
        br.finish("b3")


# ====================================================================== the controller of stage 2 with the bridge

@unittest.skipUnless(T1.LIVE, T1.SKIP_LIVE)
class Controller38d(T1.Format38, unittest.TestCase):
    """The controller in this process; the recipient, the forecaster and the executor are stand-ins, the estimator a
    stand-in program run as a separate process by the bridge."""

    OBSERVE_DELAY_S = 0.03

    def setUp(self):
        super().setUp()
        self.run_id, self.blk, sess = uid(), uid(), uid()
        self.ids = {"A": T1.task_ids(self.run_id, self.blk, sess), "B": T1.task_ids(self.run_id, self.blk, sess)}
        self.keys = {"A": uid(), "B": uid()}
        self.applies = []
        self.addrs = {"recipient": T2.serve(self, self.recipient), "forecaster": T2.serve(self, self.forecaster),
                      "executor": T2.serve(self, self.executor)}
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        for name, text in (("good", T3.STANDINS["good"]), ("delayed", DELAYED)):
            (Path(self.td.name) / f"{name}.py").write_text(text, encoding="utf-8", newline="\n")

    def controller(self, stage, bridge=True, program="good"):
        j = SC.Journal(self.dir / f"controller-{uid()[:12]}.jsonl", "controller", MODE,
                       host_label=SC.LOOPBACK_LABEL, decide_program=EX.DECIDE_PROGRAM,
                       decide_sha256=EX.decide_program_sha256(), stage=stage)
        self.addCleanup(j.finish)
        br = None
        if bridge:
            br = ES.Bridge(None, sys.executable, program=Path(self.td.name) / f"{program}.py",
                           at_use=pilot132_like_at_use, ready_timeout_s=10.0, reply_timeout_s=5.0)
            self.addCleanup(br.close_all)
        return CT.Controller(j, self.addrs, stage, SC.LOOPBACK_LABEL, br)

    def recipient(self, msg, raw, server):
        time.sleep(self.OBSERVE_DELAY_S)                    # inside the age source of the estimator
        tasks = []
        for s, n in (("A", 2), ("B", 5)):
            lines = [{"seq": 10 * i + (1 if s == "A" else 2), "bytes": 598 if s == "A" else 295,
                      "occurred_ns": 100_000_000 * (i + 1), "received_ns": 100_000_000 * (i + 1) + 1000}
                     for i in range(n)]
            tasks.append({**{f: self.ids[s][f] for f in ("session", "task", "operation")}, "records": [],
                          "lines": lines, "lines_complete": True, "lines_reason": None})
        return {"status": 200, "run_id": msg["run_id"], "block": msg["block"], "observe_id": msg["observe_id"],
                "clock_id": "recipient-0000000000bb", "observe_seq": 60, "tasks": tasks,
                "snapshot_sha256": RV.snapshot_sha256(tasks), "line_clock": {"start_seq": 3, "until_ns": 812_000_000}}

    def forecaster(self, msg, raw, server):
        return {"status": "ok", "clock_id": "forecaster-0000000000cc", "forecast_id": uid(), "value_permille": 800,
                "interval_low_permille": 700, "interval_high_permille": 900, "horizon_ms": 1000,
                "window_ns": 1_000_000_000, "service_clock_id": "service-0000000000dd", "count_id": uid()}

    def executor(self, msg, raw, server):
        self.applies.append(msg)
        return {"status": "ok", "clock_id": "executor-0000000000ee", "decision_id": msg["decision_id"],
                "apply_seq": 2, "results": [{"key": t["key"], "action": "x"} for t in msg["tasks"]]}

    def decide(self, order=("B", "A")):
        return {"type": "decide", "run_id": self.run_id, "block": self.blk, "policy": "phase_rule", "stage": 2,
                "execute": True, "tasks": [{"key": self.keys[s], **{f: self.ids[s][f] for f in
                                                                    ("session", "task", "operation")}}
                                           for s in order], "diagnostic_reference": None}

    def test_labels_of_stage_2_through_the_bridge(self):
        """prepare before the block: one process, ready; decide: the input from the registered lines only, the labels
        at use with the age from the sending of observe (the stand-in recipient answers after 30 ms), the record
        estimate before the decision, Ф from the labels, the end of the process after action_ack."""
        ctrl = self.controller(2)
        r = T1.send(ctrl, CT.make_prepare(self.run_id, self.blk))
        self.assertEqual((r["status"], r["ready"], r["reason"]), ("ok", True, None))
        r = T1.send(ctrl, self.decide())
        self.assertEqual(r["status"], "ok")
        # the stand-in labels the first task of the input (the first of the package: B) active, the second quiet
        self.assertEqual(r["actions"], [{"key": self.keys["B"], "action": "switch_variant"},
                                        {"key": self.keys["A"], "action": "no_change"}])
        recs = records(ctrl.j.path)
        self.assertEqual([x["event"] for x in recs[1:]],
                         ["estimator_prepare", "decide_received", "observe_received", "forecast_received", "estimate",
                          "decision", "decision_sent", "action_ack", "estimator_end"])
        est = next(x for x in recs if x["event"] == "estimate")
        dec = next(x for x in recs if x["event"] == "decision")
        self.assertGreaterEqual(est["elapsed_ns"], int(self.OBSERVE_DELAY_S * 1e9))      # from the sending of observe
        self.assertEqual({x["key"]: (x["label"], x["phase"]) for x in est["labels"]},
                         {self.keys["B"]: ("active", "active"), self.keys["A"]: ("quiet", "quiet")})
        self.assertEqual({t["key"]: t["label"]["value"] for t in dec["package"]["tasks"]},
                         {self.keys["B"]: "active", self.keys["A"]: "quiet"})
        self.assertEqual(sorted(est["aliases"].values()), sorted(self.keys.values()))
        self.assertEqual(est["input"]["until_ns"], 812_000_000)
        self.assertEqual([len(t["lines"]) for t in dec["package"]["tasks"]], [5, 2])      # B, then A
        self.assertEqual([len(t["events"]) for t in est["input"]["tasks"]], [5, 2])
        text = json.dumps(est["input"])
        for v in list(self.keys.values()) + [self.ids[s][f] for s in "AB" for f in ("session", "task", "operation")]:
            self.assertNotIn(v, text)
        by_alias = {t["task"]: t for t in est["input"]["tasks"]}
        for alias, key in est["aliases"].items():
            pt = next(t for t in dec["package"]["tasks"] if t["key"] == key)
            self.assertEqual(by_alias[alias]["events"], [{k: x[k] for k in ("occurred_ns", "received_ns", "bytes")}
                                                         for x in pt["lines"]])
        f = next(s for s in dec["shadow"] if s["mode"] == "F")
        self.assertEqual({a["key"]: a["phase"] for a in f["actions"]},
                         {self.keys["B"]: "active", self.keys["A"]: "quiet"})
        self.assertEqual([[t["phase"] for t in m["tasks"]] for m in self.applies], [["active", "quiet"]])
        end = next(x for x in recs if x["event"] == "estimator_end")
        self.assertEqual((end["returncode"], end["killed"]), (0, False))
        self.assertEqual([x for x in recs if E.schema_problem(x, AD.LOOP_SCHEMA_V38)], [])
        # the checker: the estimate against the package and the registered lines; an input that is not the
        # registration, a label that is not the label at use, and an estimate after the decision are found
        ch = {"decision": dec}
        self.assertEqual(EV.estimator_of_block(self.blk, ch, recs)["problems"], [])
        bad = json.loads(json.dumps(recs))
        e = next(x for x in bad if x["event"] == "estimate")
        e["input"]["tasks"][0]["events"][0]["bytes"] += 1
        e["labels"][0]["label"] = "quiet" if e["labels"][0]["label"] == "active" else "active"
        e["seq"] = dec["seq"] + 1
        self.assertEqual(sorted(EV.estimator_of_block(self.blk, ch, bad)["problems"]),
                         sorted(["estimate recorded after the decision", "the input of a task is not its registration "
                                 "of lines", "the label in the package differs from the record estimate",
                                 "the phase input differs from the label at use"]))

    def test_the_age_includes_the_reply_of_the_estimator(self):
        """The review of part 3 (PILOT132.md, items 2 and 6): a stand-in that answers 120 ms after its input line; the
        age at use runs from the sending of observe (the stand-in recipient answers after 30 ms) to the use after the
        reply, so it covers both delays, and the age bound of every label is until - request + age; the record
        estimate holds the time of the exchange (send_elapsed_ns); the checker finds an age shorter than the exchange,
        an age that does not cover the forecast and the exchange after observe, and a missing time of the exchange."""
        ctrl = self.controller(2, program="delayed")
        self.assertEqual(T1.send(ctrl, CT.make_prepare(self.run_id, self.blk))["ready"], True)
        self.assertEqual(T1.send(ctrl, self.decide())["status"], "ok")
        recs = records(ctrl.j.path)
        est = next(x for x in recs if x["event"] == "estimate")
        self.assertEqual(est["status"], "ok")
        self.assertGreaterEqual(est["send_elapsed_ns"], int(REPLY_DELAY_S * 1e9))
        self.assertGreaterEqual(est["elapsed_ns"], int(self.OBSERVE_DELAY_S * 1e9) + est["send_elapsed_ns"])
        request = 812_000_000 // ES.REQUEST_NS * ES.REQUEST_NS
        self.assertEqual({x["age_bound_ns"] for x in est["labels"]}, {812_000_000 - request + est["elapsed_ns"]})
        ch = {"decision": next(x for x in recs if x["event"] == "decision"),
              "forecast_received": next(x for x in recs if x["event"] == "forecast_received")}
        self.assertEqual(EV.estimator_of_block(self.blk, ch, recs)["problems"], [])
        for el, sel, why in ((est["send_elapsed_ns"] - 1, est["send_elapsed_ns"],
                              "the age at use is shorter than the exchange with the estimator"),
                             (est["send_elapsed_ns"] + 1, est["send_elapsed_ns"],
                              "the age at use does not cover the forecast and the exchange with the estimator after "
                              "observe"),
                             (est["elapsed_ns"], None, "no time of the exchange with the estimator (send_elapsed_ns)")):
            bad = json.loads(json.dumps(recs))
            e = next(x for x in bad if x["event"] == "estimate")
            e.update(elapsed_ns=el, send_elapsed_ns=sel)
            self.assertEqual(EV.estimator_of_block(self.blk, ch, bad)["problems"], [why])

    def test_a_decision_without_prepare_and_the_refusals_of_prepare(self):
        ctrl = self.controller(2)
        r = T1.send(ctrl, self.decide())
        self.assertEqual([a["action"] for a in r["actions"]], ["no_change", "no_change"])
        est = next(x for x in records(ctrl.j.path) if x["event"] == "estimate")
        self.assertEqual((est["status"], {x["reason"] for x in est["labels"]}),
                         ("not_prepared", {"estimator_not_prepared"}))
        self.assertEqual({x["phase"] for x in est["labels"]}, {None})
        self.assertEqual(T1.send(self.controller(1), CT.make_prepare(self.run_id, self.blk))["error"],
                         "prepare outside stage 2")
        self.assertEqual(T1.send(self.controller(2, bridge=False), CT.make_prepare(self.run_id, self.blk))["error"],
                         "estimator not configured")
        self.assertEqual(T1.send(ctrl, {"type": "prepare", "run_id": self.run_id})["error"], "prepare keys")


# ====================================================================== shared live evidence

def two_triple_plan(seed=7, stage=1):
    """Two triples of a plan of a test seed (the first of cell c2 and the first of cell c4), renumbered 1 and 2."""
    plan = PL.generate(seed, stage, T2.params())
    chosen = [next(t for t in plan["triples"] if t["cell"] == c) for c in ("c2", "c4")]
    triples, blocks = [], []
    for n, t in enumerate(chosen, 1):
        triples.append(dict(t, triple=n))
        for b in (b for b in plan["blocks"] if b["triple"] == t["triple"]):
            blocks.append(dict(b, triple=n, order=len(blocks) + 1, control=f"T{n:02d}-{b['mode']}"))
    plan.update(triples=triples, blocks=blocks, synthetic="two triples of the plan of the test seed")
    plan["balance"] = PL.balance(plan)
    return plan


_LIVE = {}


def shared_run(key: str, make, register=unittest.addModuleCleanup) -> dict:
    """One shared evidence directory per key, made once by make(directory) -> dict.  The cleanup registered for the
    module removes the directory and forgets the entry together, and an entry whose directory is gone is made again:
    a module cleanup runs when any module ends (the review of part 3: classes of this module run between classes of
    other modules)."""
    x = _LIVE.get(key)
    if x is None or not Path(x["dir"]).is_dir():
        td = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        d = Path(td.name)

        def cleanup():
            if (_LIVE.get(key) or {}).get("dir") == d:
                _LIVE.pop(key, None)
            td.cleanup()
        register(cleanup)
        _LIVE[key] = x = {"dir": d, **make(d)}
    return x


def run_test_triple(d: Path, stage: int) -> dict:
    """One run of the coordinator (run kind test, no bridge) of triple 1 of two_triple_plan(stage=stage); triple 2 is
    not run; the recount of the evidence."""
    (d / "plan.json").write_text(PL.dumps(two_triple_plan(stage=stage)), encoding="utf-8", newline="\n")
    r = subprocess.run(PY + [str(STAND / "coordinator_v38.py"), str(d / "ev"), "--plan", str(d / "plan.json"),
                             "--run-kind", "test", "--triples", "1"], capture_output=True, env=ENV, timeout=600,
                       cwd=str(d))
    return {"ev": d / "ev", "rc": r.returncode, "err": r.stderr.decode("utf-8", "replace")[-3000:],
            "res": EV.evaluate_evidence(d / "ev") if r.returncode == 0 else None}


def live() -> dict:
    """Stage 1: one run of the coordinator of triple 1 of two_triple_plan(); triple 2 is not run."""
    return shared_run("stage1", lambda d: run_test_triple(d, 1))


def live2() -> dict:
    """Stage 2 without the bridge (a test run: every label 'нет'): triple 1 of two_triple_plan(stage=2)."""
    return shared_run("stage2", lambda d: run_test_triple(d, 2))


def copy_evidence(tc, which=None) -> Path:
    td = tempfile.TemporaryDirectory()
    tc.addCleanup(td.cleanup)
    dst = Path(td.name) / "ev"
    shutil.copytree((which or live)()["ev"], dst)
    return dst


def rewrite(path: Path, recs: list) -> None:
    path.write_bytes(b"".join(SC.canonical_line(r) for r in recs))


def mode_block(co, mode):
    return next(r["block"] for r in co if r["event"] == "declare_block" and r["pilot_mode"] == mode)


class LiveCase(unittest.TestCase):
    def setUp(self):
        x = live()
        self.assertEqual(x["rc"], 0, x["err"])


# ====================================================================== the frame of the plan

@unittest.skipUnless(T1.LIVE, T1.SKIP_LIVE)
class Frame38d(LiveCase):
    def test_the_denominator_is_the_plan(self):
        """Two planned triples, one run: the triple without a run directory stays in every denominator with its
        three blocks 'не исполнен' and unknown outcomes (run_absent); no sum over cells."""
        res = live()["res"]
        self.assertEqual((res["blocks"], res["tasks"]), (6, 12))
        self.assertEqual(res["frame"]["planned_triples"], 2)
        self.assertEqual(res["frame"]["runs"], {"triple-01": "read", "triple-02": "run_absent"})
        self.assertEqual(res["frame"]["triples_per_cell"], {"c2": 1, "c4": 1})
        c4 = res["comparison"]["all_triples"]["c4"]
        self.assertEqual(c4["triples"], 1)
        self.assertEqual(c4["pairs"]["K-P"]["B_outcome"], {"at_least_one_unknown": 1, "of": 1})
        self.assertEqual(c4["pairs"]["P-D"]["recovery_ns"], {"at_least_one_unknown": 1, "of": 1})
        c2 = res["comparison"]["all_triples"]["c2"]
        self.assertEqual(c2["pairs"]["K-P"]["B_outcome"], {"B_stopped_only_in_P": 1, "of": 1})
        self.assertEqual(c2["pairs"]["P-D"]["recovery_ns"], {"fewer_A_losses_in_D": 1, "of": 1})
        exp = res["comparison"]["against_expectations"]
        self.assertTrue(all(x["matches_expectation"] is True for x in exp["c2"].values()), exp["c2"])
        self.assertEqual({k for k in exp["c2"] if "A_loss" in k},
                         {f"{p} A_loss:{m}" for p in ("K-P", "K-D", "P-D") for m in ("refusals_410", "renewals")})
        # the direction is part of the expectation (the review of part 3): the category of the table in every triple
        self.assertEqual({k: x["expected_category"] for k, x in exp["c2"].items() if k.startswith("K-P")},
                         {"K-P B_outcome": "B_stopped_only_in_P", "K-P A_loss:refusals_410": "fewer_A_losses_in_K",
                          "K-P A_loss:renewals": "fewer_A_losses_in_K", "K-P A_outcome": "same"})
        self.assertEqual(exp["c2"]["K-P B_outcome"]["as_expected"], frac(1, 1))
        # c4 has no run: no row of either kind matches or fails, each is not determined with its unknown triple
        self.assertEqual({x["expected"] for x in exp["c4"].values()}, {"difference", "no_difference"})
        for k, x in exp["c4"].items():
            self.assertEqual((x["matches_expectation"], x["at_least_one_unknown"], x["not_determined_because"]),
                             (None, frac(1, 1), "1 of 1 triples with at least one unknown"), k)
        # the triples whose packages agree on the side and the labels: the triple without a run is unknown, not equal
        allc = res["comparison"]["all_triples"]
        self.assertEqual((allc["c2"]["triples_equal"], allc["c2"]["triples_unknown"]), ([1], []))
        self.assertEqual((allc["c4"]["triples_equal"], allc["c4"]["triples_unknown"],
                          allc["c4"]["triples_with_unknown_side_or_labels"]), ([], [2], frac(1, 1)))
        self.assertEqual({c: v["triples"] for c, v in res["comparison"]["triples_with_equal_side_and_labels"].items()},
                         {"c2": 1, "c4": 0})
        self.assertEqual({c: v["triples"] for c, v in
                          res["comparison"]["triples_with_unknown_side_or_labels"].items()}, {"c2": 0, "c4": 1})
        self.assertEqual({c: v["triples"] for c, v in
                          res["comparison"]["triples_with_differing_side_or_labels"].items()}, {"c2": 0, "c4": 0})
        # the summary: per cell and mode only, unknown a category of its own
        self.assertEqual(sorted(res["summary"]), ["c2", "c4"])
        s = res["summary"]["c4"]["P"]
        self.assertEqual((s["blocks"], s["outcome_B"], s["A_refusals_410"]), (1, {"unknown": 1, "of": 1},
                                                                             {"unknown": 1, "of": 1}))
        self.assertEqual(res["summary"]["c2"]["P"]["A_refusals_410"], {"1": 1, "of": 1})
        self.assertEqual(len(res["runs"]), 1)                     # only the run that exists is recounted
        self.assertEqual(len(res["runs"][0]["blocks"]), 3)

    def test_an_unreadable_run_and_a_run_of_another_plan(self):
        ev = copy_evidence(self)
        co = ev / "triple-01" / "journals" / "coordinator.jsonl"
        data = co.read_bytes()
        co.write_bytes(data[:data.find(b"\n")])                   # no complete record
        res = EV.evaluate_evidence(ev)
        self.assertEqual(res["frame"]["runs"], {"triple-01": "read_refusal", "triple-02": "run_absent"})
        self.assertEqual(res["blocks"], 6)
        self.assertEqual(res["comparison"]["all_triples"]["c2"]["pairs"]["K-P"]["B_outcome"],
                         {"at_least_one_unknown": 1, "of": 1})
        co.write_bytes(data)
        plan = json.loads((ev / "plan.json").read_text(encoding="utf-8"))
        plan["synthetic"] += " (changed)"
        (ev / "plan.json").write_text(PL.dumps(plan), encoding="utf-8", newline="\n")
        res = EV.evaluate_evidence(ev)
        self.assertEqual(res["frame"]["runs"]["triple-01"], "read_refusal")
        rows = [b for b in EV.frame_rows(plan, res["plan_sha256"], plan["triples"][0], res["runs"][0])]
        self.assertEqual({r["frame"]["detail"] for r in rows}, {"run_start names another plan (plan_sha256)"})
        self.assertEqual({r["decision"]["label"] for r in rows}, {"не исполнен"})

    def test_a_directory_outside_the_plan_and_one_run_directory(self):
        ev = copy_evidence(self)
        shutil.copytree(ev / "triple-01", ev / "triple-09")
        res = EV.evaluate_evidence(ev)
        self.assertEqual(res["frame"]["runs_outside_the_plan"], ["triple-09"])
        self.assertEqual((res["frame"]["planned_triples"], res["blocks"]), (2, 6))
        one = EV.evaluate_evidence(ev / "triple-01")
        self.assertEqual((one["frame"]["planned_triples"], one["blocks"], one["frame"]["runs"]),
                         (1, 3, {"triple-01": "read"}))
        with self.assertRaises(AD.Refused):
            EV.evaluate_evidence(ev / "triple-09" / "journals")

    def test_the_block_start_signal_precedes_go(self):
        """clock_start_reply (200) of a block, then go_sent of each of its two clients (recorded before GO leaves),
        then clients_go; the recount checks this order per block (clock_start_order) and finds a go_sent moved before
        the reply on an altered copy (the review of part 3: the place of GO is recorded)."""
        rd = live()["ev"] / "triple-01"
        co = records(rd / "journals" / "coordinator.jsonl")
        rec = records(T1.one(rd / "journals", "recipient-*.jsonl"))
        for b in {r["block"] for r in co if r["event"] == "declare_block"}:
            seq = {r["event"]: r["seq"] for r in co if r.get("block") == b
                   and r["event"] in ("open_confirmed", "clock_start_sent", "clock_start_reply", "clients_go")}
            go = [r for r in co if r["event"] == "go_sent" and r["block"] == b]
            self.assertEqual(sorted(r["task"] for r in go),
                             sorted(r["task"] for r in co if r["event"] == "declare" and r["block"] == b))
            self.assertLess(seq["clock_start_sent"], seq["clock_start_reply"])
            self.assertTrue(all(seq["clock_start_reply"] < r["seq"] < seq["clients_go"] for r in go))
            reply = next(r for r in co if r["event"] == "clock_start_reply" and r["block"] == b)
            cs = next(r for r in rec if r["event"] == "clock_start" and r["block"] == b)
            self.assertEqual((reply["reply_status"], reply["clock_start_seq"]), (200, cs["seq"]))
            first = min(r["seq"] for r in rec if r["event"] == "line" and r.get("block") == b)
            self.assertLess(cs["seq"], first)
        run = live()["res"]["runs"][0]
        self.assertTrue(all(x["line_clock_ok"] and x["matches_journal"] for x in run["observe_check"]))
        for b in run["blocks"]:
            self.assertEqual({s: b["tasks"][s]["registration"]["complete"] for s in "AB"}, {"A": True, "B": True})
            self.assertEqual((b["clock_start_order"]["ok"], b["clock_start_order"]["problems"]), (True, []))
        self.assertEqual(live()["res"]["summary"]["c2"]["K"]["clock_start_order_ok"], {"True": 1, "of": 1})
        self.assertEqual(live()["res"]["summary"]["c4"]["K"]["clock_start_order_ok"], {"unknown": 1, "of": 1})
        # an altered copy: the first go_sent of the block of К before the clock_start_reply of its block
        d = copy_evidence(self) / "triple-01"
        f = d / "journals" / "coordinator.jsonl"
        co = records(f)
        b = mode_block(co, "K")
        reply = next(r for r in co if r["event"] == "clock_start_reply" and r["block"] == b)
        go = next(r for r in co if r["event"] == "go_sent" and r["block"] == b)
        reply["seq"], go["seq"] = go["seq"], reply["seq"]
        rewrite(f, co)
        rows = {r["pilot_mode"]: r for r in EV.recount_run(d)["blocks"]}
        self.assertEqual(rows["K"]["clock_start_order"]["problems"],
                         ["go_sent before the clock_start_reply of the block"])
        self.assertEqual({m: rows[m]["clock_start_order"]["ok"] for m in "PD"}, {"P": True, "D": True})

    def test_the_trial_view_counts_every_planned_task(self):
        """The trial view over the rows of the frame (the review of part 3): every task of every planned block is in
        the denominator; the tasks of the triple without a run are 'no decision' (run_absent), in the pairs and in the
        table label x reference."""
        x = live()
        res = x["res"]
        plan = json.loads((x["ev"] / "plan.json").read_text(encoding="utf-8"))
        rows = [r for t in plan["triples"] for r in EV.frame_rows(
            plan, res["plan_sha256"], t, next((y for y in res["runs"] if y.get("triple") == t["triple"]), None))]
        tv = EV.trial_view(rows, 1)
        self.assertEqual({c: v["tasks"] for c, v in tv.items()}, {"c2": 6, "c4": 6})
        c4 = tv["c4"]
        self.assertEqual(c4["no_decision"], {"tasks": frac(6, 6), "reasons": {"run_absent": 6}})
        self.assertEqual(c4["pairs"]["K-P"], {"differ": frac(0, 6), "same": frac(0, 6), "no_decision": frac(6, 6)})
        self.assertEqual(c4["label_x_reference"], {"A:no_decision (run_absent)": 3, "B:no_decision (run_absent)": 3,
                                                   "of": 6})
        c2 = tv["c2"]
        self.assertEqual(c2["no_decision"], {"tasks": frac(0, 6), "reasons": {}})
        for p, v in c2["pairs"].items():
            self.assertEqual(v["differ"]["numerator"] + v["same"]["numerator"], 6, p)
        self.assertEqual(c2["label_x_reference"], {"A:quiet|quiet": 3, "B:active|active": 3, "of": 6})
        # a refused decision and a block without a decision record (synthetic rows of a read run)
        r = dict(rows[0], shadow={}, frame={"reason": None, "detail": None},
                 decision={"status": "refused", "executed": False, "decision_id": None})
        self.assertEqual(EV.decision_gap(r, "A"), "decide_refused")
        r["decision"] = {"status": "incomplete", "executed": False, "decision_id": None}
        self.assertEqual(EV.decision_gap(r, "B"), "no_decision_record")
        self.assertIsNone(EV.decision_gap(rows[0], "A"))


# ====================================================================== rejects, CPU, recovery, summary

def node(seq, event, **f):
    return {"event": event, "seq": seq, **f}


class RejectsCpuRecovery38d(unittest.TestCase):
    def journal(self, cuts=("b1", "b2", "b3"), rejects=(3, 7, 8, 12), extra=()):
        """A node journal: cut records of the blocks at seq 5, 10, 15 (in the order given), rejects of the real form
        (kind, reason, message_sha256; no block) at the given seqs."""
        out = [node(1, "start")]
        for i, b in enumerate(cuts):
            if b is not None:
                out.append(node(5 * (i + 1), "cut", run_id="r" * 32, block=b, cut_id=uid()))
        for s in rejects:
            out.append(node(s, "reject", kind="bg", reason="request_id", message_sha256="0" * 64))
        return sorted(out + list(extra), key=lambda r: r["seq"])

    def test_rejects_by_their_position_between_cuts(self):
        blocks = ["b1", "b2", "b3"]
        got, after = EV.rejects_by_block(self.journal(), blocks)
        self.assertEqual({b: got[b]["count"] for b in blocks}, {"b1": 1, "b2": 2, "b3": 1})
        self.assertEqual(after, [])
        got, after = EV.rejects_by_block(self.journal(rejects=(3, 16)), blocks)
        self.assertEqual(({b: got[b]["count"] for b in blocks}, after), ({"b1": 1, "b2": 0, "b3": 0}, [16]))
        # the cut of b2 missing: b2 and b3 share the segment after the cut of b1; with rejects in it both are null
        got, _ = EV.rejects_by_block(self.journal(cuts=("b1", None, "b3")), blocks)
        self.assertEqual({b: got[b]["count"] for b in blocks}, {"b1": 1, "b2": None, "b3": None})
        self.assertIn("missing", got["b2"]["reason"])
        got, _ = EV.rejects_by_block(self.journal(cuts=("b1", None, "b3"), rejects=(3,)), blocks)
        self.assertEqual({b: got[b]["count"] for b in blocks}, {"b1": 1, "b2": 0, "b3": 0})
        # no cut of the last block: its segment runs to the end of the journal
        got, _ = EV.rejects_by_block(self.journal(cuts=("b1", "b2", None), rejects=(12,)), blocks)
        self.assertEqual((got["b3"]["count"], got["b3"]["reason"].startswith("no cut")), (None, True))
        # a repeated cut of a block: its segment cannot be told
        rep = self.journal(extra=[node(6, "cut", run_id="r" * 32, block="b1", cut_id=uid())])
        got, _ = EV.rejects_by_block(rep, blocks)
        self.assertEqual((got["b1"]["count"], got["b1"]["reason"]), (None, "more than one cut"))

    def test_the_cpu_time_of_the_service_between_adjacent_cuts(self):
        def srv(cuts, times):
            out = [node(1, "start", clock_id="service-1")]
            for i, (b, t) in enumerate(zip(cuts, times)):
                out.append(node(10 * (i + 1), "cut", block=b, clock_id="service-1"))
                if t is not None:
                    out.append(node(10 * (i + 1) + 1, "process_time", block=b, cut_seq=10 * (i + 1),
                                    process_time_ns=t, resolution_ns=100, clock_id="service-1"))
            return out
        blocks = ["b1", "b2", "b3"]
        cpu = EV.cpu_by_block(srv(blocks, [62_500_000, 203_125_000, 296_875_000]), blocks)
        self.assertEqual(cpu["b1"]["status"], "unknown")
        self.assertIn("first block", cpu["b1"]["reason"])
        self.assertEqual((cpu["b2"]["cpu_ns"], cpu["b3"]["cpu_ns"], cpu["b2"]["uncertainty_ns"]),
                         (140_625_000, 93_750_000, 15_625_000))
        cpu = EV.cpu_by_block(srv(blocks, [62_500_000, None, 296_875_000]), blocks)
        self.assertEqual((cpu["b2"]["status"], cpu["b3"]["status"]), ("unknown", "unknown"))
        cpu = EV.cpu_by_block(srv(["b1", "b3"], [1, 2]), blocks)          # the cut of b2 missing
        self.assertEqual((cpu["b2"]["status"], cpu["b3"]["status"]), ("unknown", "unknown"))
        self.assertEqual(cpu["b3"]["reason"], "the cut before is not that of the block before")
        # the review of part 3: the reading right after the start record is the earlier reading of the first block
        start = node(2, "process_time", block=None, run_id=None, cut_id=None, cut_seq=None, process_time_ns=15_625_000,
                     resolution_ns=100, clock_id="service-1")
        journal = srv(blocks, [62_500_000, 203_125_000, 296_875_000])
        cpu = EV.cpu_by_block(sorted(journal + [start], key=lambda r: r["seq"]), blocks)
        self.assertEqual((cpu["b1"]["status"], cpu["b1"]["cpu_ns"], cpu["b1"]["from_the_start_reading"]),
                         ("measured", 46_875_000, True))
        self.assertEqual((cpu["b2"]["cpu_ns"], cpu["b2"]["from_the_start_reading"]), (140_625_000, False))
        # not right after the start record (the service served something before it), or repeated: unknown
        for bad in ([dict(start, seq=3)], [start, dict(start, seq=4)]):
            cpu = EV.cpu_by_block(sorted(journal + bad, key=lambda r: r["seq"]), blocks)
            self.assertEqual(cpu["b1"]["status"], "unknown")
            self.assertIn("right after the start record", cpu["b1"]["reason"])
        # a cut before the cut of the first block: unknown
        early = [node(1, "start", clock_id="service-1"), start, node(3, "cut", block="x", clock_id="service-1")]
        cpu = EV.cpu_by_block(early + journal[1:], blocks)
        self.assertEqual(cpu["b1"]["reason"], "a cut precedes the cut of the first block of the run")

    def test_the_duration_of_recovery(self):
        k = T3.Recount38c.KEY
        rrec = T3.rrec
        base = [T3.recipient_start(), rrec(1, "open", k, 0), rrec(2, "part", k, 200, tick=2, part=1)]
        self.assertEqual(EV.losses_of(base, k, 3_000_000_000)["recovery_ns"], 0)       # no refusal
        two = base + [rrec(3, "refusal", k, 600, tick=6, part=2, status=410), rrec(4, "renewal", k, 610, tick=6),
                      rrec(5, "part", k, 631, tick=6, part=2), rrec(6, "refusal", k, 1400, tick=14, part=3, status=410),
                      rrec(7, "part", k, 1447, tick=14, part=3)]
        loss = EV.losses_of(two, k, 3_000_000_000)
        self.assertEqual((loss["recovery_ns"], loss["recovery_uncertainty_ns"]), (31_000_000 + 47_000_000,
                                                                                 2 * 15_625_000))
        late = base + [rrec(3, "refusal", k, 2990, tick=29, part=2, status=410), rrec(4, "part", k, 3100, tick=31,
                                                                                     part=2)]
        self.assertEqual(EV.losses_of(late, k, 3_000_000_000)["recovery_ns"], 110_000_000)   # late: determined
        self.assertIsNone(EV.losses_of(two[:5] + [rrec(6, "refusal", k, 1400, tick=14, part=3, status=410)], k,
                                       3_000_000_000)["recovery_ns"])                   # a refusal not repeated
        near = base + [rrec(3, "refusal", k, 2900, tick=29, part=2, status=410), rrec(4, "part", k, 2995, tick=29,
                                                                                     part=2)]
        self.assertIsNone(EV.losses_of(near, k, 3_000_000_000)["recovery_ns"])         # class not determined
        self.assertIn("recovery_ns", EV.LOSS_MEASURES)
        self.assertEqual(EV._loss_category(0, 31_000_000, "K", "P"), "fewer_A_losses_in_K")
        self.assertEqual(EV._loss_category(None, 0, "K", "P"), "at_least_one_unknown")

    def test_the_summary_per_cell_and_mode(self):
        rows = [T3.row(1, "K", "delivered"), T3.row(1, "P", "not_delivered_confirmed", 1, 1),
                T3.row(1, "D", "not_delivered_confirmed"), T3.row(2, "K", "delivered", cell="c4"),
                T3.row(2, "P", "unknown", 1, 1, executed=False, cell="c4"), T3.row(2, "D", "delivered", cell="c4")]
        rows[1]["tasks"]["A"]["losses"]["recovery_ns"] = 31_000_000
        s = EV.summary_of(rows, 1)
        self.assertEqual(sorted(s), ["c2", "c4"])
        self.assertEqual(sorted(s["c2"]), ["D", "K", "P"])
        self.assertEqual(s["c4"]["P"]["A_refusals_410"], {"unknown": 1, "of": 1})       # not executed: unknown, not 0
        self.assertEqual(s["c4"]["P"]["outcome_B"], {"unknown": 1, "of": 1})
        self.assertEqual(s["c2"]["P"]["A_recovery_ns"], {"values_ns": [31_000_000], "unknown": 0, "of": 1})
        self.assertEqual(s["c2"]["K"]["cpu_service"]["unknown"], 1)
        self.assertFalse(any(k in s for k in ("K", "P", "D", "all", "total")))


# ====================================================================== the review of part 3: synthetic records

class Expectations38d(unittest.TestCase):
    """against_expectations: the expected category from the modes of the table; true / false / not determined."""

    def rows_c2(self, triple=1, k_b="delivered", p_b="not_delivered_confirmed", d_b="not_delivered_confirmed",
                k_loss=(0, 0), p_loss=(1, 1)):
        return [T3.row(triple, "K", k_b, *k_loss), T3.row(triple, "P", p_b, *p_loss), T3.row(triple, "D", d_b)]

    def against(self, rows, cells=("c2", "c4")):
        return EV.against_expectations(EV.compare(rows, 1, cells=list(cells)), 1)

    def test_the_expected_category_holds_in_every_triple(self):
        exp = self.against(self.rows_c2(1) + self.rows_c2(2))["c2"]
        self.assertTrue(all(x["matches_expectation"] is True for x in exp.values()), exp)
        self.assertEqual((exp["K-P B_outcome"]["expected_category"], exp["K-P B_outcome"]["as_expected"]),
                         ("B_stopped_only_in_P", frac(2, 2)))
        self.assertEqual(exp["P-D A_loss:renewals"]["expected_category"], "fewer_A_losses_in_D")
        kd = exp["K-D A_loss:refusals_410"]
        self.assertEqual((kd["expected"], kd["expected_category"]), ("no_difference", "same"))

    def test_a_difference_in_the_wrong_direction_does_not_match(self):
        """B stopped only in К (not П) and fewer losses of A in П (not К): a difference, but not the expected one."""
        exp = self.against(self.rows_c2(k_b="not_delivered_confirmed", p_b="delivered", k_loss=(1, 1),
                                        p_loss=(0, 0)))["c2"]
        for k in ("K-P B_outcome", "K-P A_loss:refusals_410", "K-P A_loss:renewals", "P-D B_outcome"):
            self.assertEqual((exp[k]["matches_expectation"], exp[k]["contradicting"]), (False, frac(1, 1)), k)
        self.assertEqual(exp["K-P B_outcome"]["differ"], frac(1, 1))

    def test_unknown_is_not_determined_and_a_known_contradiction_is_false(self):
        # every triple unknown: neither a zero nor a difference is matched (the cell without a run)
        unknown = [T3.row(5, m, "unknown", executed=False, cell="c4", a="unknown") for m in "KPD"]
        exp = self.against(self.rows_c2() + unknown)["c4"]
        self.assertEqual({x["expected"] for x in exp.values()}, {"difference", "no_difference"})
        for k, x in exp.items():
            self.assertEqual((x["matches_expectation"], x["not_determined_because"]),
                             (None, "1 of 1 triples with at least one unknown"), k)
        # one triple as expected and one with an unknown outcome of B: not determined, with the number
        exp = self.against(self.rows_c2(1) + self.rows_c2(2, p_b="unknown"))["c2"]
        self.assertEqual((exp["K-P B_outcome"]["matches_expectation"], exp["K-P B_outcome"]["not_determined_because"],
                          exp["K-P B_outcome"]["at_least_one_unknown"]),
                         (None, "1 of 2 triples with at least one unknown", frac(1, 2)))
        # a triple against the expectation next to an unknown one: false, whatever the unknown would be
        exp = self.against(self.rows_c2(1, p_b="delivered") + self.rows_c2(2, p_b="unknown"))["c2"]
        self.assertEqual((exp["K-P B_outcome"]["matches_expectation"], exp["K-P B_outcome"]["contradicting"]),
                         (False, frac(1, 2)))
        # a cell of the table without a triple in the frame: not determined
        exp = self.against(self.rows_c2(), cells=("c2",))
        self.assertEqual({x["matches_expectation"] for x in exp["c1"].values()}, {None})
        self.assertEqual({x["not_determined_because"] for x in exp["c1"].values()},
                         {"no triple of the cell in the frame"})


class EqualTriples38d(unittest.TestCase):
    def test_a_triple_counts_as_equal_only_with_three_recorded_packages_and_known_values(self):
        rows = [T3.row(n, m, "delivered") for n in (1, 2, 3, 4) for m in "KPF"]
        rows[3]["decision"]["package_sha256"] = None            # triple 2: one package not recorded
        rows[7]["forecast"]["side"] = None                      # triple 3: the side of one forecast not known
        rows[11]["tasks"]["B"]["label"]["recorded"] = False     # triple 4: a label not recorded in its package
        c = EV.compare(rows, 2)["c2"]
        self.assertEqual((c["triples_equal"], c["triples_differing"], c["triples_unknown"]), ([1], [], [2, 3, 4]))
        self.assertEqual(c["triples_with_unknown_side_or_labels"], frac(3, 4))
        # stage 1: the reference of the checker must be known
        rows = [T3.row(1, m, "delivered") for m in "KPD"]
        rows[0]["tasks"]["A"]["label"]["reference"] = None
        self.assertEqual(EV.compare(rows, 1)["c2"]["triples_unknown"], [1])


class Binding38d(unittest.TestCase):
    """The inputs of the shadow decisions and the package against the snapshot of its observe (chain_of)."""

    def decision(self, j):
        return next(r for r in j["ctrl"] if r["event"] == "decision")

    def test_the_chains_of_both_stages_are_bound(self):
        for stage in (1, 2):
            b, j = T3.chain_records(stage=stage)
            ch = EV.chain_of(b, j, stage)
            self.assertEqual((ch["status"], ch["failures"]), ("complete", []), stage)

    def test_the_phase_input_of_F_is_the_label_of_its_task_in_the_package(self):
        b, j = T3.chain_records(stage=2)
        f = next(s for s in self.decision(j)["shadow"] if s["mode"] == "F")
        a = next(x for x in f["actions"] if x["key"] == T3.K[0])        # the label of this task is quiet
        a.update(phase="active", action=LP.decide("phase_rule", 750, "active"))
        ch = EV.chain_of(b, j, 2)
        self.assertEqual((ch["status"], ch["failures"]),
                         ("unbound", ["the phase input of F is not the label of its task in the package"]))
        # the label taken out of the package (its SHA-256 recomputed): Ф has no input of its task
        b, j = T3.chain_records(stage=2)
        dec = self.decision(j)
        del dec["package"]["tasks"][0]["label"]
        dec["package_sha256"] = SC38.package_sha256(dec["package"])
        self.assertEqual(EV.chain_of(b, j, 2)["failures"],
                         ["the package holds no label of a task of the shadow decision of F"])
        # К and П read no phase
        b, j = T3.chain_records(stage=2)
        k = next(s for s in self.decision(j)["shadow"] if s["mode"] == "K")
        k["actions"][0]["phase"] = "quiet"
        self.assertEqual(EV.chain_of(b, j, 2)["failures"], ["the shadow decision of K reads a phase"])

    def test_the_phase_input_of_D_and_the_stage(self):
        b, j = T3.chain_records(stage=1)
        d = next(s for s in self.decision(j)["shadow"] if s["mode"] == "D")
        d["actions"][1].update(phase="quiet", action=LP.decide("reference_phase", 750, "quiet"))
        self.assertEqual(EV.chain_of(b, j, 1)["failures"],
                         ["the phase input of D is not the diagnostic reference of its task"])
        b, j = T3.chain_records(stage=1)
        self.assertEqual(EV.chain_of(b, j, 2)["failures"],
                         ["the decision names another stage than the run",
                          "the shadow decisions are not those of the modes of the stage"])

    def test_the_package_against_the_snapshot_of_its_observe(self):
        b, j = T3.chain_records()
        dec = self.decision(j)
        dec["package"]["tasks"][1]["lines"][0]["bytes"] += 1
        dec["package_sha256"] = SC38.package_sha256(dec["package"])
        ch = EV.chain_of(b, j)
        self.assertEqual((ch["status"], ch["failures"]), ("unbound", ["the package differs from the snapshot of its "
                                                                      "observe"]))
        b, j = T3.chain_records()
        next(r for r in j["rec"] if r["event"] == "observe")["line_clock"]["until_ns"] += 1
        self.assertEqual(EV.chain_of(b, j)["failures"],
                         ["the observe of the package differs from the observe record of the block"])
        b, j = T3.chain_records()
        j["co"] = [r for r in j["co"] if not (r["event"] == "declare" and r["key"] == T3.K[1])]
        self.assertEqual(EV.chain_of(b, j)["failures"],
                         ["the package names other tasks than the declaration of the block"])


class OrderOfTheBlock38d(unittest.TestCase):
    """The order of the bridge (PILOT132.md, item 1) and of the block start signal before GO."""

    B = "b" * 32

    def bridge(self, reply_seq=11, ready=True, prepare_seq=2):
        b = self.B
        co = [{"event": "estimator_declared", "seq": 5},
              {"event": "estimator_prepare_sent", "block": b, "seq": 10},
              {"event": "block_start", "block": b, "seq": 12}, {"event": "background_go", "block": b, "seq": 13}]
        if reply_seq is not None:
            co.append({"event": "estimator_prepare_reply", "block": b, "seq": reply_seq, "ready": ready,
                       "reply_status": "ok"})
        ctrl = [{"event": "estimator_prepare", "block": b, "seq": prepare_seq, "status": "ready"},
                {"event": "decide_received", "block": b, "seq": 3}]
        return sorted(co, key=lambda r: r["seq"]), sorted(ctrl, key=lambda r: r["seq"])

    def test_the_order_of_the_bridge(self):
        b = self.B
        self.assertEqual(EV.bridge_order(b, *self.bridge()), [])
        self.assertEqual(EV.bridge_order(b, *self.bridge(reply_seq=14)),
                         ["estimator_prepare_reply after block_start", "estimator_prepare_reply after background_go"])
        self.assertEqual(EV.bridge_order(b, *self.bridge(ready=False)),
                         ["the estimator was not ready before the block (estimator_prepare_reply)"])
        self.assertEqual(EV.bridge_order(b, *self.bridge(prepare_seq=4)), ["estimator_prepare after decide_received"])
        self.assertEqual(EV.bridge_order(b, *self.bridge(reply_seq=None)),
                         ["0 estimator_prepare_reply records of the block"])
        # the problems of the order are problems of the estimator of the block
        co, ctrl = self.bridge(reply_seq=14)
        out = EV.estimator_of_block(b, {"decision": None}, ctrl, co)
        self.assertEqual(out["ok"], False)
        self.assertIn("estimator_prepare_reply after block_start", out["problems"])

    def test_a_test_run_of_stage_2_without_the_bridge(self):
        """Stage 2 without the bridge (no estimator_declared): accepted only in a run of kind test; a trial or main
        run, or a run whose kind is not named, is a problem of the block (the recheck of part 3, the second addendum).
        With the bridge the run kind does not matter (a test run may have it: LiveStage2Estimator38d)."""
        b = self.B
        pkg = {"tasks": [{"key": "k", "label": {"value": None, "reason": CT.ESTIMATOR_ABSENT}}]}
        co = [{"event": "run_start", "seq": 2}]
        out = EV.estimator_of_block(b, {"decision": {"package": pkg}}, [], co, "test")
        self.assertEqual((out["configured"], out["problems"], out["ok"]), (False, [], True))
        for kind in ("trial", "main", None):
            out = EV.estimator_of_block(b, {"decision": {"package": pkg}}, [], co, kind)
            self.assertEqual((out["configured"], out["problems"], out["ok"]),
                             (False, [f"stage-2 run of kind {kind} without the bridge"], False), kind)
        self.assertEqual(EV.estimator_of_block(b, {"decision": {"package": pkg}}, [], co)["problems"],
                         ["stage-2 run of kind None without the bridge"])
        pkg["tasks"][0]["label"] = {"value": "quiet", "reason": "immediate"}
        out = EV.estimator_of_block(b, {"decision": {"package": pkg}}, [{"event": "estimate", "block": b}], co, "test")
        self.assertEqual(out["problems"], ["records of the bridge without estimator_declared in the coordinator "
                                           "journal", f"a label of the package is not 'нет' ({CT.ESTIMATOR_ABSENT})"])
        co_, ctrl = self.bridge()
        for kind in ("test", "trial", "main"):
            out = EV.estimator_of_block(b, {"decision": None}, ctrl, co_, kind)
            self.assertEqual((out["configured"], out["problems"]), (True, ["0 estimate records of the block"]), kind)

    def test_the_block_start_signal_before_go(self):
        b, run = self.B, "r" * 32
        tasks = {s: {"run_id": run, "block": b, "session": "5" * 32, "task": t, "operation": o}
                 for s, t, o in (("A", "6" * 32, "8" * 32), ("B", "7" * 32, "9" * 32))}

        other = {"run_id": run, "block": b, "session": "5" * 32, "task": "f" * 32, "operation": "e" * 32}

        def co(reply=10, ga=11, gb=12, go=13, status=200, extra=None):
            out = [{"event": "clients_go", "block": b, "run_id": run, "seq": go}]
            if reply is not None:
                out.append({"event": "clock_start_reply", "block": b, "run_id": run, "seq": reply,
                            "reply_status": status})
            for seq, t in ((ga, tasks["A"]), (gb, tasks["B"]), (extra, other)):
                if seq is not None:
                    out.append({"event": "go_sent", **t, "seq": seq})
            return sorted(out, key=lambda r: r["seq"])
        self.assertEqual(EV.clock_start_order(b, co(), tasks)["problems"], [])
        # the recheck of part 3: a go_sent of a third task, in its place between the reply and clients_go, is found
        # (the declared clients each have exactly one go_sent, so it is the only problem)
        out = EV.clock_start_order(b, co(go=14, extra=13), tasks)
        self.assertEqual((out["ok"], out["problems"]), (False, ["a go_sent names a task that is not declared in the "
                                                                "block"]))
        self.assertEqual(len(out["go_sent"]), 3)
        self.assertEqual(EV.clock_start_order(b, co(reply=12, gb=10), tasks)["problems"],
                         ["go_sent before the clock_start_reply of the block"])
        self.assertEqual(EV.clock_start_order(b, co(reply=14), tasks)["problems"],
                         ["go_sent before the clock_start_reply of the block",
                          "clients_go before the clock_start_reply of the block"])
        self.assertEqual(EV.clock_start_order(b, co(gb=None), tasks)["problems"],
                         ["0 go_sent records for the client of task B"])
        self.assertEqual(EV.clock_start_order(b, co(gb=14), tasks)["problems"], ["go_sent after clients_go"])
        self.assertEqual(EV.clock_start_order(b, co(status=409), tasks)["problems"],
                         ["the clock_start_reply of the block is not 200"])
        self.assertEqual(EV.clock_start_order(b, co(reply=None), tasks)["problems"],
                         ["0 clock_start_reply records of the block"])


# ====================================================================== negative cases of the recount (live copies)

@unittest.skipUnless(T1.LIVE, T1.SKIP_LIVE)
class NegativeRecount38d(LiveCase):
    """Altered copies of the live triple (the review's survivors R1-R8): each change is found by the recount layer."""

    def copy_run(self):
        return copy_evidence(self) / "triple-01"

    def row(self, res, mode):
        return next(b for b in res["blocks"] if b["pilot_mode"] == mode)

    def test_decision_recorded_after_decision_sent(self):
        d = self.copy_run()
        co = records(d / "journals" / "coordinator.jsonl")
        b = mode_block(co, "P")
        f = next((d / "loop").glob("controller-*.jsonl"))
        recs = records(f)
        dec = next(r for r in recs if r["event"] == "decision" and r["block"] == b)
        sent = next(r for r in recs if r["event"] == "decision_sent" and r["block"] == b)
        dec["seq"], sent["seq"] = sent["seq"], dec["seq"]
        rewrite(f, recs)
        row = self.row(EV.recount_run(d), "P")
        self.assertEqual(row["chain"]["status"], "unbound")
        self.assertIn("decision recorded after decision_sent", row["chain"]["failures"])
        self.assertFalse(row["usable_3_5"])

    def test_the_side_of_the_forecast_against_an_inverted_target(self):
        d = self.copy_run()
        f = d / "journals" / "coordinator.jsonl"
        co = records(f)
        b = mode_block(co, "K")
        d_ = next(r for r in co if r["event"] == "declare_block" and r["block"] == b)
        d_["target_side"] = "low" if d_["target_side"] == "high" else "high"
        rewrite(f, co)
        res = EV.recount_run(d)
        self.assertEqual(self.row(res, "K")["forecast"]["side_as_target"], False)
        self.assertEqual({self.row(res, m)["forecast"]["side_as_target"] for m in ("P", "D")}, {True})

    def test_a_delay_over_250_ms(self):
        d = self.copy_run()
        co = records(d / "journals" / "coordinator.jsonl")
        b = mode_block(co, "D")
        f = next((d / "loop").glob("controller-*.jsonl"))
        recs = records(f)
        ack = next(r for r in recs if r["event"] == "action_ack" and r["block"] == b)
        ack["perf_ns"] += 300_000_000
        rewrite(f, recs)
        row = self.row(EV.recount_run(d), "D")
        self.assertEqual(row["delay"]["state"], "violated")
        self.assertGreater(row["delay"]["elapsed_ns"], 300_000_000)
        self.assertFalse(row["usable_3_5"])

    def test_a_forecast_after_the_decision_and_a_rotation_of_another_decision(self):
        d = self.copy_run()
        co = records(d / "journals" / "coordinator.jsonl")
        b = mode_block(co, "P")
        f = next((d / "loop").glob("controller-*.jsonl"))
        recs = records(f)
        frc = next(r for r in recs if r["event"] == "forecast_received" and r["block"] == b)
        dec = next(r for r in recs if r["event"] == "decision" and r["block"] == b)
        frc["seq"], dec["seq"] = dec["seq"], frc["seq"]
        rewrite(f, recs)
        rf = next((d / "journals").glob("recipient-*.jsonl"))
        rrecs = records(rf)
        rot = next(r for r in rrecs if r["event"] == "rotation" and r["block"] == b)
        rot["decision_id"] = uid()
        rewrite(rf, rrecs)
        row = self.row(EV.recount_run(d), "P")
        self.assertIn("forecast received after the decision", row["chain"]["failures"])
        self.assertIn("rotation of another decision in the block", row["chain"]["failures"])
        self.assertFalse(row["forecast"]["received_before_decision"])

    def test_a_redirected_coverage_confirmation_resealed(self):
        """The coverage_confirmed of B (block of П) names the deadline_covered of A (final73.s4_copy), the coordinator
        journal resealed (block_file and run_end digests recomputed): the base finds the coverage failure on the
        recipient clock, every task of it is unknown (variant 1 of 73); the issued rows stay, and the stored segment
        of the coordinator no longer equals the journal.  (On the base of 3.4 the credit of rule 3.7 cannot be the
        only check that fails: a redirected or repeated confirmation is refused by the base first.)"""
        d = self.copy_run()
        f = d / "journals" / "coordinator.jsonl"
        co = records(f)
        b = mode_block(co, "P")
        decl = {(r["block"], r["side"]): r for r in co if r["event"] == "declare"}
        rc = records(next((d / "journals").glob("recipient-*.jsonl")))
        da = next(r for r in rc if r["event"] == "deadline_covered" and r["task"] == decl[(b, "regular")]["task"])
        c = next(r for r in co if r["event"] == "coverage_confirmed" and r["task"] == decl[(b, "additional")]["task"])
        c.update(covered_seq=da["seq"], covering_seq=da["covering_seq"], since_open_mono_ns=da["since_open_mono_ns"])
        M = EV.M38F
        for r in co:
            if r["event"] == "block_file" and r.get("status") == "written":
                end = next(x for x in co if x["event"] == "block_end" and x["block"] == r["block"])
                a, z, _, chain = M.chain_points(co)[end["seq"]]
                r.update(coordinator_from_bytes=a, coordinator_to_bytes=z, coordinator_chain_sha256=chain)
            elif r["event"] == "run_end":
                seal = next(x for x in co if x["event"] == "seal")
                a, z, _, chain = M.chain_points(co)[seal["seq"]]
                r.update(seal_from_bytes=a, seal_to_bytes=z, seal_chain_sha256=chain)
        rewrite(f, co)
        res = EV.recount_run(d)
        self.assertIn("coverage", {x["kind"] for x in res["recount"]["failures"]})
        for row in res["blocks"]:
            self.assertEqual({s: row["tasks"][s]["outcome"] for s in "AB"}, {"A": "unknown", "B": "unknown"})
        pre = self.row(res, "P")["preliminary"]
        self.assertEqual((pre["status"], pre["segments_match_journals"]), ("verified", False))
        self.assertEqual(pre["journals_changed_after_issue"], ["coordinator.jsonl"])

    def test_a_boundary_removed_after_the_block_file(self):
        d = self.copy_run()
        f = d / "journals" / "coordinator.jsonl"
        co = records(f)
        last = max((r for r in co if r["event"] == "declare_block"), key=lambda r: r["order"])["block"]
        rewrite(f, [r for r in co if r["event"] != "seal"])
        res = EV.recount_run(d)
        pre = next(b for b in res["blocks"] if b["block"] == last)["preliminary"]
        self.assertEqual(pre["status"], "differs")
        self.assertIn("no boundary follows the block_file record", pre["problems"])

    def test_rejects_of_the_service_and_the_meter_on_a_live_copy(self):
        """A reject of the service and one of the meter, in the form the programs write (no block field), put in the
        segment of the second block of their journals: the row 'errors' assigns each to that block only."""
        d = self.copy_run()
        co = records(d / "journals" / "coordinator.jsonl")
        order = [r["block"] for r in sorted((r for r in co if r["event"] == "declare_block"),
                                            key=lambda r: r["order"])]
        for pattern, kind, target in (("service-*.jsonl", "bg", "accept"), ("meter-*.jsonl", "block", "request")):
            p = next((d / "journals").glob(pattern))
            recs = records(p)
            cuts = [r["seq"] for r in recs if r["event"] == "cut"]
            i = next(n for n, r in enumerate(recs) if r["event"] == target and cuts[0] < r["seq"] < cuts[1])
            keep = {k: recs[i][k] for k in ("event", "role", "clock_id", "seq", "perf_ns", "mono_ns", "wall_utc_ns",
                                             "mode")}
            recs[i] = {**keep, "event": "reject", "kind": kind, "reason": "test", "message_sha256": "0" * 64}
            rewrite(p, recs)
        res = EV.recount_run(d)
        got = {b["block"]: {r: b["errors"]["reject_records"][r]["count"] for r in ("service", "meter")}
               for b in res["blocks"]}
        self.assertEqual([got[b] for b in order], [{"service": 0, "meter": 0}, {"service": 1, "meter": 1},
                                                   {"service": 0, "meter": 0}])
        self.assertEqual({r: res["reject_records"][r]["total"] for r in ("service", "meter")},
                         {"service": 1, "meter": 1})

    def test_a_package_that_differs_from_its_observe(self):
        """The review of part 3: the registered lines of A in the package of the block of Д changed (its SHA-256
        recomputed, so only the binding to the observe can find it): the chain is unbound."""
        d = self.copy_run()
        co = records(d / "journals" / "coordinator.jsonl")
        b = mode_block(co, "D")
        f = next((d / "loop").glob("controller-*.jsonl"))
        recs = records(f)
        dec = next(r for r in recs if r["event"] == "decision" and r["block"] == b)
        key_a = next(r["key"] for r in co if r["event"] == "declare" and r["block"] == b and r["side"] == "regular")
        t = next(x for x in dec["package"]["tasks"] if x["key"] == key_a)
        t["lines"][0]["bytes"] += 1
        dec["package_sha256"] = SC38.package_sha256(dec["package"])
        rewrite(f, recs)
        row = self.row(EV.recount_run(d), "D")
        self.assertEqual((row["chain"]["status"], row["chain"]["failures"]),
                         ("unbound", ["the package differs from the snapshot of its observe"]))
        self.assertEqual(row["tasks"]["A"]["registration"]["package_equals_observe"], False)
        self.assertFalse(row["usable_3_5"])
        self.assertTrue(all(self.row(live()["res"]["runs"][0], m)["chain"]["status"] == "complete" for m in "KPD"))

    def test_the_errors_row_needs_the_journals_of_the_closed_table(self):
        """The review of part 3: the journal of the background client and the journal of the client of B of the second
        block removed: those parts of the row 'errors' are null with the reason and so is the count; the other blocks
        keep their count."""
        d = self.copy_run()
        co = records(d / "journals" / "coordinator.jsonl")
        order = [r["block"] for r in sorted((r for r in co if r["event"] == "declare_block"),
                                            key=lambda r: r["order"])]
        b2 = order[1]
        bg = next(r for r in co if r["event"] == "declare_background" and r["block"] == b2)
        (d / "background" / f"background-{bg['task']}.jsonl").unlink()
        tb = next(r for r in co if r["event"] == "declare" and r["block"] == b2 and r["side"] == "additional")
        (d / "journals" / f"client-{tb['task']}.jsonl").unlink()
        rows = {r["block"]: r for r in EV.recount_run(d)["blocks"]}
        e = rows[b2]["errors"]
        self.assertEqual((e["count"], e["background_requests_not_ok"], e["client_answers_not_200_or_410"],
                          e["client_journals"], e["client_journals_expected"]), (None, None, None, 1, 2))
        self.assertEqual(e["count_unknown_because"],
                         ["answers of the client of task B: 0 journals of the client of the task",
                          "background requests: 0 journals of the background client of the block"])
        self.assertIsNone(rows[b2]["load"]["background_requests"])
        loss = rows[b2]["tasks"]["B"]["losses"]
        self.assertEqual((loss["client_answers_410"], loss["agrees_with_client"]), (None, None))
        before = {r["block"]: r["errors"]["count"] for r in live()["res"]["runs"][0]["blocks"]}
        for b in (order[0], order[2]):
            self.assertEqual(rows[b]["errors"]["count"], before[b])
            self.assertIsNotNone(before[b])

    def test_the_errors_row_with_a_repeated_journal_of_the_closed_table(self):
        """The recheck of part 3 (the other half of fix 7): the journal of the client of A of the first block and the
        journal of the background client of the third block each present twice (a copy under another name): the
        recount takes neither of two journals, so those parts of the row 'errors' are null with the reason '2
        journals ...' and so is the count, and the check of the answers 410 of A against the recipient is null; the
        second block keeps its count."""
        d = self.copy_run()
        co = records(d / "journals" / "coordinator.jsonl")
        order = [r["block"] for r in sorted((r for r in co if r["event"] == "declare_block"),
                                            key=lambda r: r["order"])]
        ta = next(r for r in co if r["event"] == "declare" and r["block"] == order[0] and r["side"] == "regular")
        shutil.copyfile(d / "journals" / f"client-{ta['task']}.jsonl", d / "journals" / f"client-{uid()}.jsonl")
        bg = next(r for r in co if r["event"] == "declare_background" and r["block"] == order[2])
        shutil.copyfile(d / "background" / f"background-{bg['task']}.jsonl",
                        d / "background" / f"background-{uid()}.jsonl")
        rows = {r["block"]: r for r in EV.recount_run(d)["blocks"]}
        e = rows[order[0]]["errors"]
        self.assertEqual((e["count"], e["client_answers_not_200_or_410"], e["client_journals"],
                          e["client_journals_expected"]), (None, None, 1, 2))
        self.assertEqual(e["count_unknown_because"],
                         ["answers of the client of task A: 2 journals of the client of the task"])
        self.assertIsNotNone(e["background_requests_not_ok"])
        loss = rows[order[0]]["tasks"]["A"]["losses"]
        self.assertEqual((loss["client_answers_410"], loss["agrees_with_client"], loss["client_journal"]),
                         (None, None, "2 journals of the client of the task"))
        self.assertEqual(rows[order[0]]["tasks"]["B"]["losses"]["client_journal"], "one")
        e = rows[order[2]]["errors"]
        self.assertEqual((e["count"], e["background_requests_not_ok"], e["client_journals"]), (None, None, 2))
        self.assertEqual(e["count_unknown_because"],
                         ["background requests: 2 journals of the background client of the block"])
        self.assertIsNone(rows[order[2]]["load"]["background_requests"])
        before = {r["block"]: r["errors"]["count"] for r in live()["res"]["runs"][0]["blocks"]}
        self.assertIsNotNone(before[order[1]])
        self.assertEqual(rows[order[1]]["errors"]["count"], before[order[1]])

    def test_the_side_check_reads_the_planned_runs_of_the_plan_only(self):
        """The review of part 3: a copy of the run outside the plan (triple-07) is listed and gives no package; a
        planned directory whose run_start names another triple fails the check; without plan.json the evidence is
        refused.  evaluate_v38 gives its frame to the same check."""
        cp = copy_evidence(self)
        shutil.copytree(cp / "triple-01", cp / "triple-07")
        res = SC38.check_evidence(cp)
        self.assertEqual((res["runs_outside_the_plan"], [r["run"] for r in res["runs"]], res["runs_absent"]),
                         (["triple-07"], ["triple-01"], ["triple-02"]))
        self.assertEqual((res["packages"], res["repeated_keys"]), (3, []))
        self.assertEqual(res["frame"]["plan_sha256"], live()["res"]["plan_sha256"])
        ev = EV.evaluate_evidence(cp)
        self.assertEqual((ev["side_check"]["runs_outside_the_plan"], ev["side_check"]["packages"]), (["triple-07"], 3))
        self.assertEqual(EV.evaluate_evidence(cp / "triple-01")["side_check"]["packages"], 3)
        shutil.copytree(cp / "triple-01", cp / "triple-02")              # planned, but its run names triple 1
        res = SC38.check_evidence(cp)
        self.assertEqual((res["ok"], res["runs_refused"]), (False, ["triple-02"]))
        self.assertIn("another triple", next(r for r in res["runs"] if r["run"] == "triple-02")["refused"])
        (cp / "plan.json").unlink()
        with self.assertRaises(ValueError):
            SC38.check_evidence(cp)
        # the recheck of part 3: the plan of the directory changed (as in Frame38d), so the run_start of the planned
        # run names another plan: the run is refused and the check fails
        cp2 = copy_evidence(self)
        plan = json.loads((cp2 / "plan.json").read_text(encoding="utf-8"))
        plan["synthetic"] += " (changed)"
        (cp2 / "plan.json").write_text(PL.dumps(plan), encoding="utf-8", newline="\n")
        res = SC38.check_evidence(cp2)
        self.assertEqual((res["ok"], res["runs_refused"], res["runs_absent"]), (False, ["triple-01"], ["triple-02"]))
        self.assertNotEqual(res["frame"]["plan_sha256"], live()["res"]["plan_sha256"])
        self.assertIn("another plan", next(r for r in res["runs"] if r["run"] == "triple-01")["refused"])
        self.assertEqual(res["packages"], 0)


# ====================================================================== the side check from the evidence

@unittest.skipUnless(T1.LIVE, T1.SKIP_LIVE)
class SideEvidence38d(LiveCase):
    def test_the_side_check_of_the_packages_of_a_run(self):
        """sidecheck_v38.py --evidence: the packages of the decision records and the sides of the closed table; one
        triple (one opening and package order) makes position and open_rank fully separating, so the check fails
        (exit 1), as it must on such evidence; the registration is complete for both sides."""
        ev = live()["ev"]
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "side.json"
            r = subprocess.run(PY + [str(STAND / "sidecheck_v38.py"), "--evidence", str(ev), "--out", str(out)],
                               capture_output=True, env=ENV, timeout=120, cwd=td)
            self.assertEqual(r.returncode, 1, r.stderr.decode("utf-8", "replace"))
            doc = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual((doc["format"], doc["input"], doc["packages"], doc["run_kinds"], doc["trial"]),
                         ("sidecheck-v38", "evidence", 3, ["test"], False))
        self.assertEqual([(x["run"], x["decisions"], x["refused"]) for x in doc["runs"]], [("triple-01", 3, None)])
        self.assertEqual((doc["frame"]["triples"], doc["runs_absent"], doc["runs_outside_the_plan"]),
                         ([1, 2], ["triple-02"], []))
        self.assertEqual(sorted(doc["side_predictable_fields"]), ["open_rank", "position"])
        self.assertEqual(doc["fields"]["registration"]["table"], {"complete": {"A": 3, "B": 3}})
        self.assertTrue(doc["fields"]["registration"]["balanced"])
        self.assertEqual(doc["keys_not_in_closed_table"], [])
        self.assertEqual(live()["res"]["side_check"]["fields"], doc["fields"])
        # a run whose journals cannot be read fails the check
        cp = copy_evidence(self)
        (cp / "triple-01" / "journals" / "coordinator.jsonl").write_bytes(b'{"event": [')
        res = SC38.check_evidence(cp)
        self.assertEqual((res["ok"], res["runs_refused"]), (False, ["triple-01"]))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(SC38.main(["x.json", "--evidence", str(cp)]), 2)


# ====================================================================== stage 2 without the bridge (live)

@unittest.skipUnless(T1.LIVE, T1.SKIP_LIVE)
class Stage2Binding38d(unittest.TestCase):
    """A test run of stage 2 without the bridge (every label 'нет', Ф no_change) and altered copies of it: the phase
    input of Ф must be the label of its task in the package (the review of part 3)."""

    def setUp(self):
        x = live2()
        self.assertEqual(x["rc"], 0, x["err"])

    def copy_run(self):
        return copy_evidence(self, live2) / "triple-01"

    def test_the_live_triple_of_stage_2_without_the_bridge(self):
        res = live2()["res"]
        run = res["runs"][0]
        self.assertEqual((res["stage"], run["problems_v38"]), (2, []))
        for b in run["blocks"]:
            self.assertEqual((b["chain"]["status"], b["chain"]["failures"]), ("complete", []), b["pilot_mode"])
            self.assertEqual((b["estimator"]["configured"], b["estimator"]["problems"], b["estimator"]["ok"]),
                             (False, [], True))
            self.assertEqual({s: (b["tasks"][s]["label"]["value"], b["tasks"][s]["label"]["reason"],
                                  b["tasks"][s]["label"]["recorded"]) for s in "AB"},
                             {s: (None, CT.ESTIMATOR_ABSENT, True) for s in "AB"})
            self.assertEqual({s: b["shadow"][s]["F"] for s in "AB"}, {"A": "no_change", "B": "no_change"})
            self.assertTrue(b["clock_start_order"]["ok"])
        self.assertEqual(res["summary"]["c2"]["F"]["estimator_ok"], {"True": 1, "of": 1})
        # the label 'нет' recorded in all three packages is known: the triple agrees on the side and the labels
        self.assertEqual(res["comparison"]["all_triples"]["c2"]["triples_equal"], [1])
        self.assertEqual(run["run_kind"], "test")

    def test_a_trial_or_main_run_of_stage_2_without_the_bridge(self):
        """The recheck of part 3 (the second addendum): the coordinator refuses a trial or main run of stage 2 without
        the bridge (CoordinatorStage2Refusal38d), and the recount, which reads the records itself, finds such a run
        too: the live test run with the run_kind of its run_start changed to main and to trial gives in every block a
        problem of the estimator (ok false) and estimator_ok False in the summary; the labels stay 'нет'."""
        for kind in ("main", "trial"):
            ev = copy_evidence(self, live2)
            f = ev / "triple-01" / "journals" / "coordinator.jsonl"
            co = records(f)
            rs = next(r for r in co if r["event"] == "run_start")
            self.assertEqual(rs["run_kind"], "test")
            rs["run_kind"] = kind
            rewrite(f, co)
            res = EV.evaluate_evidence(ev)
            run = res["runs"][0]
            self.assertEqual((res["frame"]["runs"]["triple-01"], run["run_kind"], run["problems_v38"]),
                             ("read", kind, []))
            for b in run["blocks"]:
                est = b["estimator"]
                self.assertEqual((est["configured"], est["problems"], est["ok"]),
                                 (False, [f"stage-2 run of kind {kind} without the bridge"], False),
                                 (kind, b["pilot_mode"]))
                self.assertEqual({s: b["tasks"][s]["label"]["reason"] for s in "AB"},
                                 {s: CT.ESTIMATOR_ABSENT for s in "AB"})
            self.assertEqual({m: res["summary"]["c2"][m]["estimator_ok"] for m in "KPF"},
                             {m: {"False": 1, "of": 1} for m in "KPF"}, kind)

    def test_the_phase_input_of_F_against_the_package_on_altered_copies(self):
        d = self.copy_run()
        co = records(d / "journals" / "coordinator.jsonl")
        key_b = {m: next(r["key"] for r in co if r["event"] == "declare" and r["block"] == mode_block(co, m)
                         and r["side"] == "additional") for m in "KF"}
        f = next((d / "loop").glob("controller-*.jsonl"))
        recs = records(f)
        dec = {m: next(r for r in recs if r["event"] == "decision" and r["block"] == mode_block(co, m)) for m in "KF"}
        value = dec["K"]["package"]["forecast"]["value_permille"]
        # the shadow decision of Ф in the block of К reads 'active' for B, the package holds 'нет'
        a = next(x for s in dec["K"]["shadow"] if s["mode"] == "F" for x in s["actions"] if x["key"] == key_b["K"])
        a.update(phase="active", action=LP.decide("phase_rule", value, "active"))
        # the package of the block of Ф says 'active' for B (its SHA-256 recomputed), Ф read 'нет'
        t = next(x for x in dec["F"]["package"]["tasks"] if x["key"] == key_b["F"])
        t["label"] = {**t["label"], "value": "active", "reason": "immediate"}
        dec["F"]["package_sha256"] = SC38.package_sha256(dec["F"]["package"])
        rewrite(f, recs)
        rows = {r["pilot_mode"]: r for r in EV.recount_run(d)["blocks"]}
        for m in "KF":
            self.assertEqual((rows[m]["chain"]["status"], rows[m]["chain"]["failures"]),
                             ("unbound", ["the phase input of F is not the label of its task in the package"]), m)
            self.assertFalse(rows[m]["usable_3_5"])
        self.assertEqual(rows["F"]["estimator"]["problems"],
                         [f"a label of the package is not 'нет' ({CT.ESTIMATOR_ABSENT})"])
        self.assertEqual(rows["P"]["chain"]["status"], "complete")


# ====================================================================== stage 2 with pilot132 (live)

@unittest.skipUnless(T1.LIVE and T3.HAS_MAIN132, T1.SKIP_LIVE if not T1.LIVE else T3.SKIP_MAIN132)
class LiveStage2Estimator38d(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        d = Path(cls.td.name)
        (d / "plan.json").write_text(PL.dumps(T2.synthetic_plan(stage=2)), encoding="utf-8", newline="\n")
        r = subprocess.run(PY + [str(STAND / "coordinator_v38.py"), str(d / "ev"), "--plan", str(d / "plan.json"),
                                 "--run-kind", "test", "--estimator-root", str(T3.MAIN132),
                                 "--estimator-python", sys.executable], capture_output=True, env=ENV, timeout=900,
                           cwd=str(d))
        cls.d, cls.rc, cls.err = d, r.returncode, r.stderr.decode("utf-8", "replace")[-3000:]
        cls.res = EV.evaluate_evidence(d / "ev") if r.returncode == 0 else None

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def test_one_triple_of_stage_2_with_the_bridge(self):
        self.assertEqual(self.rc, 0, self.err)
        d, res = self.d, self.res
        run = res["runs"][0]
        self.assertEqual((res["stage"], run["problems_v38"]), (2, []))
        co = records(d / "ev" / "triple-01" / "journals" / "coordinator.jsonl")
        dec = next(x for x in co if x["event"] == "estimator_declared")
        self.assertEqual((dec["program_sha256"], dec["files"]), (ES.PILOT132_SHA256, 72))
        for b in run["blocks"]:
            est = b["estimator"]
            # the order of the bridge, the estimate against the package and the age against the exchange: no problem
            self.assertEqual((est["configured"], est["prepare"]["status"], est["end"], est["problems"]),
                             (True, "ready", {"returncode": 0, "killed": False}, []), b["pilot_mode"])
            self.assertEqual(est["estimate"]["status"], "ok")
            self.assertGreaterEqual(est["estimate"]["elapsed_ns"], est["estimate"]["send_elapsed_ns"])
            self.assertEqual((b["chain"]["status"], b["clock_start_order"]["ok"]), ("complete", True))
            for s in "AB":
                lab = b["tasks"][s]["label"]
                self.assertIn(lab["value"], ("active", "quiet", None))
                self.assertEqual(b["tasks"][s]["registration"]["complete"], True)
            f = b["shadow"]
            for s in "AB":
                self.assertEqual(f[s]["F"], LP.decide("phase_rule", b["forecast"]["value_permille"],
                                                      b["tasks"][s]["label"]["value"]))
        self.assertTrue(res["side_check"]["fields"]["registration"]["balanced"])
        self.assertEqual(list(d.glob("**/%SystemDrive%")), [])

    def test_the_order_of_the_bridge_on_an_altered_copy(self):
        """The review of part 3 (PILOT132.md, item 1): the estimator_prepare_reply of the block of К moved after its
        block_start (coordinator journal), the estimator_prepare of the block of П after its decide_received
        (controller journal): each is a problem of the estimator of its block."""
        self.assertEqual(self.rc, 0, self.err)
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        d = Path(td.name) / "triple-01"
        shutil.copytree(self.d / "ev" / "triple-01", d)
        f = d / "journals" / "coordinator.jsonl"
        co = records(f)
        bk, bp = mode_block(co, "K"), mode_block(co, "P")
        rep = next(r for r in co if r["event"] == "estimator_prepare_reply" and r["block"] == bk)
        start = next(r for r in co if r["event"] == "block_start" and r["block"] == bk)
        rep["seq"], start["seq"] = start["seq"], rep["seq"]
        rewrite(f, co)
        g = next((d / "loop").glob("controller-*.jsonl"))
        ctrl = records(g)
        prep = next(r for r in ctrl if r["event"] == "estimator_prepare" and r["block"] == bp)
        drc = next(r for r in ctrl if r["event"] == "decide_received" and r["block"] == bp)
        prep["seq"], drc["seq"] = drc["seq"], prep["seq"]
        rewrite(g, ctrl)
        rows = {r["pilot_mode"]: r for r in EV.recount_run(d)["blocks"]}
        self.assertIn("estimator_prepare_reply after block_start", rows["K"]["estimator"]["problems"])
        self.assertIn("estimator_prepare after decide_received", rows["P"]["estimator"]["problems"])
        self.assertEqual((rows["K"]["estimator"]["ok"], rows["P"]["estimator"]["ok"]), (False, False))
        self.assertEqual(rows["F"]["estimator"]["problems"], [])

    def test_the_coordinator_refuses_a_bridge_it_cannot_use(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            for stage in (1, 2):
                (d / f"p{stage}.json").write_text(PL.dumps(T2.synthetic_plan(stage=stage)), encoding="utf-8",
                                                  newline="\n")
            cases = [(["--plan", str(d / "p1.json"), "--run-kind", "test", "--estimator-root", str(T3.MAIN132),
                       "--estimator-python", sys.executable], "belongs to stage 2"),
                     (["--plan", str(d / "p2.json"), "--run-kind", "test", "--estimator-root", str(d),
                       "--estimator-python", sys.executable], "differ from the frozen files"),
                     (["--plan", str(d / "p2.json"), "--run-kind", "test", "--estimator-root", str(T3.MAIN132)],
                      "go together")]
            for n, (args, why) in enumerate(cases):
                r = subprocess.run(PY + [str(STAND / "coordinator_v38.py"), str(d / f"ev{n}"), *args],
                                   capture_output=True, env=ENV, timeout=300, cwd=td)
                self.assertEqual(r.returncode, 2, why)
                self.assertIn(why, r.stderr.decode("utf-8", "replace"))
                self.assertFalse((d / f"ev{n}").exists())


class CoordinatorStage2Refusal38d(unittest.TestCase):
    def test_a_plan_of_stage_2_needs_the_bridge_for_trial_and_main(self):
        """No process is started: the coordinator refuses before it makes the evidence directory."""
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            plan = PL.generate(7, 2, T2.params())
            (d / "plan.json").write_text(PL.dumps(plan), encoding="utf-8", newline="\n")
            for kind in ("trial", "main"):
                r = subprocess.run(PY + [str(STAND / "coordinator_v38.py"), str(d / f"ev-{kind}"), "--plan",
                                         str(d / "plan.json"), "--run-kind", kind], capture_output=True, env=ENV,
                                   timeout=300, cwd=td)
                self.assertEqual(r.returncode, 2)
                self.assertIn("needs the bridge to the estimator", r.stderr.decode("utf-8", "replace"))
                self.assertFalse((d / f"ev-{kind}").exists())


# ====================================================================== the shared live evidence

class SharedEvidence38d(unittest.TestCase):
    def test_the_shared_evidence_is_forgotten_with_its_directory(self):
        """The review of part 3: the cleanup of a shared evidence directory (a module cleanup, which runs when any
        module ends) forgets the entry with the directory, and an entry whose directory is gone is made again; a
        cleanup of an older directory does not drop a newer entry."""
        made, cleanups = [], []
        self.addCleanup(lambda: [f() for f in cleanups])

        def make(d):
            made.append(d)
            (d / "x.txt").write_text("x", encoding="utf-8")
            return {"n": len(made)}
        key = "unit-" + uid()
        a = shared_run(key, make, cleanups.append)
        self.assertIs(shared_run(key, make, cleanups.append), a)
        self.assertEqual((a["n"], len(cleanups)), (1, 1))
        cleanups[0]()                                    # as the module cleanup does
        self.assertNotIn(key, _LIVE)
        self.assertFalse(a["dir"].exists())
        b = shared_run(key, make, cleanups.append)
        self.assertEqual((b["n"], b["dir"].is_dir()), (2, True))
        shutil.rmtree(b["dir"])                          # gone without the cleanup: made again
        c = shared_run(key, make, cleanups.append)
        self.assertEqual((c["n"], c["dir"].is_dir()), (3, True))
        cleanups[1]()                                    # the cleanup of b leaves the entry of c
        self.assertIs(_LIVE[key], c)
        cleanups[2]()
        self.assertNotIn(key, _LIVE)
        self.assertFalse(c["dir"].exists())


# ====================================================================== one seed, the files

class Plan38d(unittest.TestCase):
    def test_one_seed_for_both_stages_and_the_same_plan(self):
        self.assertEqual(PL.DECLARED_SEED, 2026122501)
        self.assertFalse(hasattr(PL, "DECLARED_SEEDS"))
        for seed in T2.TEST_SEEDS:
            p1, p2 = PL.generate(seed, 1, T2.params()), PL.generate(seed, 2, T2.params())
            self.assertTrue(PL.same_plan_with_f_for_d(p1, p2), seed)
            self.assertEqual([t["mode_order"] for t in p2["triples"]],
                             [["F" if m == "D" else m for m in t["mode_order"]] for t in p1["triples"]])
            self.assertFalse(PL.same_plan_with_f_for_d(p1, PL.generate(seed + 1, 2, T2.params())))
            self.assertFalse(PL.same_plan_with_f_for_d(p2, p1))


class Files38d(unittest.TestCase):
    def test_new_files_no_machine_paths_no_forbidden_words(self):
        marks = ["claude" + "-checks", "C:" + "/Users", "F:" + "/claude", "C:" + "\\Users", "F:" + "\\claude"]
        texts = {name: (STAND / name).read_text(encoding="utf-8") for name in NEW_FILES}
        texts["test_stand_v38d.py"] = Path(__file__).read_text(encoding="utf-8")
        texts["pilot76/README.md"] = (PILOT / "README.md").read_text(encoding="utf-8")
        for name in ("ADDENDUM76.md", "addendum76.json", "ADDENDUM76_2.md", "addendum76_2.json"):
            texts[name] = (PILOT / name).read_text(encoding="utf-8")
        old = "20261225" + "02"                               # the second seed of the earlier proposal is gone
        for name, text in texts.items():
            self.assertNotIn(old, text, name)
            for m in marks:
                self.assertNotIn(m, text, name)
            low = text.lower()
            for w in T2.WORDS:
                self.assertNotIn(w, low, (name, w))
            self.assertNotIn("\t", text, name)
            self.assertNotIn("\r", text, name)
        self.assertEqual(SC.FORMAT, "stand-v3.4")
        self.assertEqual(list(STAND.glob("__pycache__")), [])


if __name__ == "__main__":
    unittest.main()
