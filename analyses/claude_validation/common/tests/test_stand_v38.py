"""stand/ format stand-v3.8, stage 1 of pilot 76 (PILOT76.md, ред. 4, sec. 2, 3, 5): the exchange level.  rotate and
observe at the recipient, count and reject at the delivery service, the task templates A and B, the background client,
the executor with the unchanged decide of loop_v35.py, the reader of v3.8 journals and the side check of the decision
packages.

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_stand_v38 -v

Recipient38, Service38 and Adapter38 call the handlers of the new programs inside this process, with journals in a
temporary directory and no socket; the format string stand_common_v3.FORMAT is set for such a test and restored after
it.  Templates38 and SideCheck38 start nothing.  ExecutorOrder38 runs the executor in this process against a stand-in
recipient served in this process on 127.0.0.1.  Refusal38 starts the executor and imports adapter_v38 in separate
processes on copies of the stand programs in a temporary directory (one copy changed per test; the branch is only
read).  Executor38, Live38 and Integration38 start the programs as separate processes on 127.0.0.1 only, in temporary
directories, and every process is stopped at the end of its test (killed in the clean-up if a test fails); they are
skipped with a message when 127.0.0.1 cannot be bound, and a skip is not a pass.  The tests added after the review of
stage 1 (findings 1-10 of its result) are named in README_v38.md, sec. 16.
Integration38 runs one block: recipient, service, executor, clients A and B and the background client, one manual
decision that rotates the lease of A.  No trial or main run of the pilot is started.
Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт.
"""
import collections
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
import types
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
TESTS = Path(__file__).resolve().parent
STAND = TESTS.parent / "stand"
PILOT = TESTS.parent / "pilot76"
for p in (STAND, TESTS):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import adapter_v38 as AD  # noqa: E402
import background_v38 as BG  # noqa: E402
import client_v38 as CL  # noqa: E402
import evaluate_v3 as E  # noqa: E402
import executor_v38 as EX  # noqa: E402
import loop_v35 as LP  # noqa: E402
import recipient_v38 as RV  # noqa: E402
import service_v38 as SV  # noqa: E402
import sidecheck_v38 as SC38  # noqa: E402
import stand_common_v3 as SC  # noqa: E402
from stand_common_v3 import AfterReply  # noqa: E402

MODE = "controls-3500"
PY = [sys.executable, "-X", "utf8", "-B"]
ENV = {k: v for k, v in os.environ.items() if k not in ("STAND_BIND", "STAND_SERVICE_ADDR", "STAND_HOST_LABEL")}
ENV["PYTHONDONTWRITEBYTECODE"] = "1"
NEW_FILES = ("recipient_v38.py", "service_v38.py", "client_v38.py", "background_v38.py", "executor_v38.py",
             "adapter_v38.py", "sidecheck_v38.py", "README_v38.md")
COMMON = ("event", "role", "clock_id", "seq", "perf_ns", "mono_ns", "wall_utc_ns", "mode")


def uid():
    return CL.uid()


def can_bind():
    try:
        with socket.socket() as s:
            s.bind((SC.LOCAL_HOST, 0))
        return True
    except OSError:
        return False


LIVE = can_bind()
SKIP_LIVE = "127.0.0.1 cannot be bound: processes not started (a skip is not a pass)"


def records(path) -> list:
    """Complete lines of a journal that may still be written (a torn last line is left out)."""
    data = Path(path).read_bytes()
    body = data[:data.rfind(b"\n") + 1]
    return [json.loads(x) for x in body.decode("utf-8").split("\n") if x]


def one(directory, pattern):
    found = sorted(Path(directory).glob(pattern))
    if len(found) != 1:
        raise AssertionError(f"{len(found)} files {pattern} in {Path(directory).name}")
    return found[0]


def key5(ids):
    """The five task keys of identifiers or of a record (None where a record has no such field)."""
    return [ids.get(k) for k in AD.KEY]


def task_ids(run, blk, session=None):
    return CL.new_task_ids(run, blk, session)


class Format38:
    """In-process tests: stand_common_v3.FORMAT is stand-v3.8 for the test and restored after it."""

    def setUp(self):
        saved = SC.FORMAT
        SC.FORMAT = RV.FORMAT_V38
        self.addCleanup(setattr, SC, "FORMAT", saved)
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.dir = Path(td.name)


def send(node, msg):
    """The handler of a node as sc.serve calls it (the line is the compact JSON of the message)."""
    out = node.handle(msg, SC.dumps_line(msg), None)
    if isinstance(out, AfterReply):
        out.after(True, time.perf_counter_ns())
        out = out.reply
    return out


# ====================================================================== recipient (in this process)

class Recipient38(Format38, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.node = RV.Recipient(self.dir, MODE, label=SC.LOOPBACK_LABEL)
        self.node.open_journal(0)
        self.addCleanup(self.node.j.finish, reason="stop")
        self.run_id, self.blk, sess = uid(), uid(), uid()
        self.A, self.B = task_ids(self.run_id, self.blk, sess), task_ids(self.run_id, self.blk, sess)
        self.lease = {"A": uid(), "B": uid()}
        for s, ids in (("A", self.A), ("B", self.B)):
            r = send(self.node, {"type": "open", **ids, "operation_type": "deliver-3-parts", "lease": self.lease[s]})
            self.assertEqual(r["status"], 200)

    def journal(self):
        return records(one(self.dir, "recipient-*.jsonl"))

    def attempt(self, ids, part, tick, lease, payload="x"):
        return send(self.node, {"type": "attempt", **ids, "tick": tick, "part": part, "lease": lease, "payload": payload})

    def rotate(self, ids, did):
        return send(self.node, RV.make_rotate(ids, did))

    def assert_schema(self):
        S = AD.SCHEMA_V38
        bad = [(r["seq"], r["event"], E.schema_problem(r, S)) for r in self.journal() if E.schema_problem(r, S)]
        self.assertEqual(bad, [])

    def test_rotate_replaces_only_the_lease_of_its_task(self):
        r = self.rotate(self.A, uid())
        self.assertEqual((r["status"], r["task"], type(r["rotation_seq"])), (200, self.A["task"], int))
        self.assertEqual(self.attempt(self.A, 1, 2, self.lease["A"])["status"], 410)
        self.assertEqual(self.attempt(self.B, 1, 2, self.lease["B"])["status"], 200)
        recs = self.journal()
        rot = [x for x in recs if x["event"] == "rotation"]
        self.assertEqual(len(rot), 1)
        self.assertEqual(key5(rot[0]), key5(self.A))
        self.assertEqual(rot[0]["message_sha256"], SC.sha256_text(SC.dumps_line(RV.make_rotate(self.A, rot[0]["decision_id"]))))
        ref = [x for x in recs if x["event"] == "refusal"]
        self.assertEqual([(key5(x), x["tick"], x["part"], x["status"]) for x in ref], [(key5(self.A), 2, 1, 410)])
        part = [x for x in recs if x["event"] == "part"]
        self.assertEqual([key5(x) for x in part], [key5(self.B)])
        self.assert_schema()

    def test_old_lease_refused_then_renewal_and_new_lease_accepted(self):
        self.assertEqual(self.attempt(self.A, 1, 2, self.lease["A"])["status"], 200)
        self.rotate(self.A, uid())
        r410 = self.attempt(self.A, 2, 6, self.lease["A"])
        self.assertEqual(r410["status"], 410)
        ren = send(self.node, {"type": "renew", **self.A, "tick": 6})
        self.assertEqual(ren["status"], 200)
        self.assertNotIn(ren["lease"], self.lease.values())
        self.assertEqual(self.attempt(self.A, 2, 6, ren["lease"])["status"], 200)
        self.assertEqual(self.attempt(self.A, 3, 14, self.lease["A"])["status"], 410)     # the old lease stays refused
        ev = [(x["event"], x.get("tick"), x.get("part")) for x in self.journal() if key5(x) == key5(self.A)
              and x["event"] in ("part", "refusal", "renewal", "rotation")]
        self.assertEqual(ev, [("part", 2, 1), ("rotation", None, None), ("refusal", 6, 2), ("renewal", 6, None),
                              ("part", 6, 2), ("refusal", 14, 3)])
        by_seq = {x["seq"]: x for x in self.journal()}
        self.assertEqual(by_seq[r410["ack_seq"]]["event"], "refusal")
        self.assertEqual(by_seq[ren["ack_seq"]]["event"], "renewal")

    def test_repeated_decision_id_refused(self):
        did = uid()
        self.assertEqual(self.rotate(self.A, did)["status"], 200)
        again = self.rotate(self.A, did)
        self.assertEqual((again["status"], again["error"]), (409, "decision_id repeated"))
        self.assertEqual(self.rotate(self.B, did)["status"], 200)      # one decision covers the tasks of its block
        other = task_ids(self.run_id, uid())
        send(self.node, {"type": "open", **other, "operation_type": "deliver-3-parts", "lease": uid()})
        far = self.rotate(other, did)
        self.assertEqual((far["status"], far["error"]), (409, "decision_id of another block"))
        recs = self.journal()
        self.assertEqual(sum(x["event"] == "rotation" for x in recs), 2)
        rej = [x for x in recs if x["event"] == "reject"]
        self.assertEqual([(x["kind"], x["reason"], x["decision_id"]) for x in rej],
                         [("rotate", "decision_id repeated", did), ("rotate", "decision_id of another block", did)])
        self.assertEqual(self.attempt(self.A, 1, 2, self.lease["A"])["status"], 410)   # rotated once, not twice
        self.assert_schema()

    def test_rotate_of_an_unknown_task_and_malformed_rotate(self):
        r = self.rotate(task_ids(self.run_id, self.blk), uid())
        self.assertEqual((r["status"], r["error"]), (404, "task not open"))
        bad = RV.make_rotate(self.A, uid())
        cases = [({**bad, "lease": uid()}, "rotate keys"), ({k: v for k, v in bad.items() if k != "decision_id"},
                                                             "rotate keys"),
                 ({**bad, "decision_id": "X" * 32}, "identifier is not 32 lowercase hex"),
                 ({**bad, "task": 5}, "identifier is not 32 lowercase hex")]
        for msg, why in cases:
            r = send(self.node, msg)
            self.assertEqual((r["status"], r["error"]), (400, why), msg)
        recs = self.journal()
        self.assertEqual(sum(x["event"] == "rotation" for x in recs), 0)
        rej = [x for x in recs if x["event"] == "reject"]
        self.assertEqual(len(rej), 5)
        self.assertTrue(all(x["message_sha256"] and x["kind"] == "rotate" for x in rej))
        self.assertNotIn("decision_id", rej[3])            # only identifiers of the form of a key are recorded
        self.assertEqual(self.attempt(self.A, 1, 2, self.lease["A"])["status"], 200)
        self.assert_schema()

    def test_observe_returns_the_snapshot_of_the_block(self):
        send(self.node, {"type": "probe", **self.B, "part": 1, "probe_id": "p:1"})
        self.attempt(self.A, 1, 2, self.lease["A"])
        self.attempt(self.A, 2, 6, uid())                                       # refusal
        send(self.node, {"type": "renew", **self.A, "tick": 6})
        self.rotate(self.B, uid())
        send(self.node, {"type": "bogus", **self.A})                            # reject: not in the snapshot
        other = task_ids(self.run_id, uid())
        send(self.node, {"type": "open", **other, "operation_type": "deliver-3-parts", "lease": uid()})
        oid = uid()
        r = send(self.node, RV.make_observe(self.run_id, self.blk, oid))
        self.assertEqual((r["status"], r["observe_id"]), (200, oid))
        self.assertEqual([t["task"] for t in r["tasks"]], [self.A["task"], self.B["task"]])   # order of the opens
        recs = self.journal()
        want = []
        for ids in (self.A, self.B):
            mine = [x for x in recs if key5(x) == key5(ids) and x["event"] in RV.SNAPSHOT_EVENTS
                    and x["seq"] < r["observe_seq"]]
            # handlers called in this process (no readings of the server) register no line, and the block has no
            # clock_start: the registration of lines is not complete (tests/test_stand_v38d.py: the registration)
            want.append({"session": ids["session"], "task": ids["task"], "operation": ids["operation"],
                         "records": [{"seq": x["seq"], "event": x["event"], "tick": x.get("tick"), "part": x.get("part"),
                                      "status": 410 if x["event"] == "refusal" else 200,
                                      "payload_bytes": x.get("payload_bytes")} for x in mine],
                         "lines": [], "lines_complete": False, "lines_reason": "no_block_clock"})
        self.assertEqual(r["tasks"], want)
        self.assertIsNone(r["line_clock"])
        # the prefix of PILOT76.md, sec. 3 (open, probe, part, refusal, renewal); the rotation of B is not in it
        self.assertEqual([[e["event"] for e in t["records"]] for t in r["tasks"]],
                         [["open", "part", "refusal", "renewal"], ["open", "probe"]])
        self.assertEqual(RV.SNAPSHOT_EVENTS, ("open", "probe", "part", "refusal", "renewal"))
        obs = next(x for x in recs if x["event"] == "observe")
        self.assertEqual((obs["seq"], obs["tasks"], obs["snapshot_sha256"]), (r["observe_seq"], r["tasks"],
                                                                              r["snapshot_sha256"]))
        self.assertEqual(RV.snapshot_sha256(r["tasks"]), r["snapshot_sha256"])
        self.assertEqual(AD.snapshot_of(recs, self.run_id, self.blk, obs["seq"]), r["tasks"])
        self.assertEqual([(x["matches_journal"], x["digest_ok"], x["line_clock_ok"]) for x in AD.observe_check(recs)],
                         [(True, True, True)])
        self.attempt(self.A, 3, 14, uid())          # after the snapshot: not in it, the stored record is unchanged
        self.assertEqual(next(x for x in self.journal() if x["event"] == "observe")["tasks"], r["tasks"])
        rep = send(self.node, RV.make_observe(self.run_id, self.blk, oid))
        self.assertEqual((rep["status"], rep["error"]), (409, "observe_id repeated"))
        none = send(self.node, RV.make_observe(self.run_id, uid(), uid()))
        self.assertEqual((none["status"], none["error"]), (404, "no task of the block"))
        self.assert_schema()

    def test_reject_for_malformed_messages(self):
        cases = [({"type": "bogus"}, 400, "message type"),
                 ({"type": "attempt", **self.A, "part": 1, "lease": self.lease["A"], "payload": "x"}, 400, "tick"),
                 ({"type": "renew", **self.A, "tick": None}, 400, "tick"),
                 ({"type": "attempt", **self.A, "tick": 2, "part": 7, "lease": self.lease["A"], "payload": "x"}, 400,
                  "part number"),
                 ({"type": "observe", "run_id": self.run_id, "block": self.blk}, 400, "observe keys"),
                 ({"type": "open", **self.A, "operation_type": "deliver-3-parts", "lease": uid()}, 409, "already open"),
                 ({"type": "probe", **task_ids(self.run_id, self.blk), "part": 1, "probe_id": "q"}, 404, "task not open"),
                 ({"type": "attempt", **{**self.A, "session": ""}, "tick": 2, "part": 1, "lease": "l", "payload": "x"},
                  404, "task not open"),
                 ({"type": ["x"]}, 400, "message type")]
        for msg, status, why in cases:
            r = send(self.node, msg)
            self.assertEqual((r["status"], r["error"]), (status, why), msg)
        rej = [x for x in self.journal() if x["event"] == "reject"]
        self.assertEqual([(x["kind"], x["reason"]) for x in rej], [(m.get("type") if type(m.get("type")) is str else
                                                                   "invalid", w) for m, _, w in cases])
        self.assertTrue(all(x["message_sha256"] == SC.sha256_text(SC.dumps_line(m)) for x, (m, _, _) in zip(rej, cases)))
        self.assertNotIn("session", rej[7])                # an empty session is not recorded (3.4: recorded, refused)
        # the renewal without a tick changed nothing: the lease of the open is still valid
        self.assertEqual(self.attempt(self.A, 1, 2, self.lease["A"])["status"], 200)
        self.assertEqual(sum(x["event"] == "renewal" for x in self.journal()), 0)
        self.assert_schema()

    def test_tick_and_probe_id_rules(self):
        """A renewal or an attempt needs a tick that is an int >= 0, a probe a probe_id of 1..128 printable ASCII
        characters without spaces (3.4 recorded int(tick) and str(probe_id), which the closed schema refuses); a
        refused message changes nothing.  A kind that is not a short lowercase word is recorded as 'invalid'."""
        la = self.lease["A"]
        cases = [({"type": "renew", **self.A, "tick": -1}, "tick"),
                 ({"type": "renew", **self.A, "tick": True}, "tick"),
                 ({"type": "attempt", **self.A, "tick": 2.7, "part": 1, "lease": la, "payload": "x"}, "tick"),
                 ({"type": "attempt", **self.A, "tick": "3", "part": 1, "lease": la, "payload": "x"}, "tick"),
                 ({"type": "attempt", **self.A, "tick": -2, "part": 1, "lease": la, "payload": "x"}, "tick"),
                 ({"type": "probe", **self.B, "part": 1, "probe_id": ""}, "probe_id"),
                 ({"type": "probe", **self.B, "part": 1, "probe_id": "a b"}, "probe_id"),
                 ({"type": "probe", **self.B, "part": 1, "probe_id": "x" * 129}, "probe_id"),
                 ({"type": "probe", **self.B, "part": 1, "probe_id": 7}, "probe_id"),
                 ({"type": "probe", **self.B, "part": 1}, "probe_id")]
        for msg, why in cases:
            r = send(self.node, msg)
            self.assertEqual((r["status"], r["error"]), (400, why), msg)
        r = send(self.node, {"type": "Attempt", **self.A})
        self.assertEqual((r["status"], r["error"]), (400, "message type"))
        recs = self.journal()
        self.assertFalse(any(x["event"] in ("renewal", "part", "probe") for x in recs))
        rej = [x for x in recs if x["event"] == "reject"]
        self.assertEqual([x["reason"] for x in rej], [w for _, w in cases] + ["message type"])
        self.assertEqual(rej[-1]["kind"], "invalid")
        self.assertEqual([x.get("tick") for x in rej[:5]], [-1, None, None, None, -2])   # only integers are kept
        # accepted: tick 0 and a probe_id of 128 characters; the lease of the open is unchanged
        self.assertEqual(send(self.node, {"type": "probe", **self.B, "part": 1, "probe_id": "p" * 128})["status"], 200)
        self.assertEqual(self.attempt(self.A, 1, 0, la)["status"], 200)
        self.assert_schema()

    def test_observe_is_atomic_with_concurrent_attempts(self):
        """The snapshot and the observe record are taken under one lock: while another thread sends attempts all the
        time, every observe record equals the snapshot recomputed from the records of the same journal with a lower
        seq (a probe for the review's mutant that released the lock between the two: 20 of 20 differed)."""
        stop = threading.Event()

        def attempts():
            n = 0
            while not stop.is_set():
                n += 1
                self.attempt(self.A, 1 + n % 3, n, self.lease["A"])

        th = threading.Thread(target=attempts, daemon=True)
        th.start()
        try:
            for _ in range(20):
                self.assertEqual(send(self.node, RV.make_observe(self.run_id, self.blk, uid()))["status"], 200)
                time.sleep(0.002)
        finally:
            stop.set()
            th.join(timeout=10)
        recs = self.journal()
        checks = AD.observe_check(recs)
        self.assertEqual(len(checks), 20)
        self.assertTrue(all(c["matches_journal"] and c["digest_ok"] for c in checks), checks)
        self.assertGreater(sum(x["event"] == "part" for x in recs), 20)


# ====================================================================== service (in this process)

class Service38(Format38, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.node = SV.Service(self.dir, MODE, label=SC.LOOPBACK_LABEL)
        self.node.open_journal(0)
        self.writer = threading.Thread(target=self.node.writer, daemon=True)
        self.writer.start()
        self.addCleanup(self.close)
        self.run_id, self.blk = uid(), uid()
        self.ids = task_ids(self.run_id, self.blk)

    def close(self):
        self.node.settle()
        self.node.j.finish()
        self.node.records.put(None)
        self.writer.join(timeout=5)

    def journal(self):
        self.node.settle()
        return records(one(self.dir, "service-*.jsonl"))

    def bg(self, rid=None):
        return send(self.node, {"type": "bg", "request_id": rid or uid(), **self.ids})

    def count(self, cid=None):
        return send(self.node, SV.make_count(self.run_id, self.blk, cid or uid()))

    def test_count_counts_accepts_of_the_last_1000_ms_on_the_service_clock(self):
        old = [self.bg() for _ in range(3)]
        time.sleep(1.05)
        new = [self.bg() for _ in range(2)]
        c = self.count()
        self.assertEqual((c["status"], c["accepts"], c["window_ns"]), ("ok", 2, 1_000_000_000))
        recs = self.journal()
        acc = {x["request_id"]: x for x in recs if x["event"] == "accept"}
        rec = next(x for x in recs if x["event"] == "count")
        self.assertEqual((rec["seq"], rec["accepts"]), (c["count_seq"], 2))
        self.assertEqual((rec["first_accept_seq"], rec["last_accept_seq"]),
                         (acc[new[0]["request_id"]]["seq"], acc[new[1]["request_id"]]["seq"]))
        self.assertTrue(all(acc[r["request_id"]]["read_perf_ns"] < rec["request_perf_ns"] - rec["window_ns"]
                            for r in old))
        self.assertEqual([(x["ok"], x["counted_accepts_precede"], x["answer_ok"]) for x in AD.count_check(recs)],
                         [(True, True, True)])
        self.assertEqual(AD.accepts_between(recs, rec["request_perf_ns"] - rec["window_ns"], rec["request_perf_ns"]), 2)
        ans = [x for x in recs if x["event"] == "count_answer"]
        self.assertEqual([(x["count_seq"], x["count_id"], x["reply_written"]) for x in ans],
                         [(rec["seq"], c["count_id"], True)])

    def controlled(self, clock):
        """service_v38 reads the clock given here; the journal and every other module keep the real clocks."""
        return mock.patch.object(SV, "time", types.SimpleNamespace(perf_counter_ns=lambda: clock[0], sleep=time.sleep))

    def at(self, clock, msg):
        """As send, with the reply written at the controlled reading (the 'after' mark of sc.serve)."""
        out = self.node.handle(msg, SC.dumps_line(msg), None)
        out.after(True, clock[0])
        return out.reply

    def test_count_answer_and_the_horizon_of_the_forecast(self):
        """The horizon is [replied_perf_ns, + 1000 ms) of the count_answer; it is known only when the journal shows
        that every accept read before its end was written."""
        t0 = 5_000_000_000
        clock = [t0]
        bg = {"type": "bg", **self.ids}
        with self.controlled(clock):
            self.at(clock, {**bg, "request_id": uid()})
            clock[0] = t0 + 500_000_000
            c = self.at(clock, SV.make_count(self.run_id, self.blk, uid()))
            for off in (700_000_000, 1_499_999_999):
                clock[0] = t0 + off
                self.at(clock, {**bg, "request_id": uid()})
            self.node.settle()
            before = AD.horizon_accepts(records(one(self.dir, "service-*.jsonl")), c["count_id"])
            clock[0] = t0 + 1_500_000_000
            self.at(clock, {**bg, "request_id": uid()})
            self.node.settle()
        recs = self.journal()
        ans = next(x for x in recs if x["event"] == "count_answer")
        self.assertEqual(ans["replied_perf_ns"], t0 + 500_000_000)
        self.assertIsNone(before)
        h = AD.horizon_accepts(recs, c["count_id"])
        self.assertEqual((h["start_perf_ns"], h["end_perf_ns"], h["accepts"]), (t0 + 500_000_000, t0 + 1_500_000_000, 2))
        self.assertIsNone(AD.horizon_accepts(recs, uid()))

    def test_count_window_bounds_with_a_controlled_clock(self):
        """Read marks (ns after an origin) 0, 5e8, 1e9 - 1, 1e9, 1.5e9; count c1 at 2e9: window [1e9, 2e9).  An accept
        read at 2e9 is not before c2 at 2e9; c3 at 2e9 + 1 ns: window [1e9 + 1, 2e9 + 1)."""
        t0 = 5_000_000_000
        clock = [t0]
        rid = {}
        bg = {"type": "bg", **self.ids}
        with self.controlled(clock):
            for off in (0, 500_000_000, 999_999_999, 1_000_000_000, 1_500_000_000):
                clock[0] = t0 + off
                rid[off] = self.at(clock, {**bg, "request_id": uid()})["request_id"]
            clock[0] = t0 + 2_000_000_000
            c1 = self.at(clock, SV.make_count(self.run_id, self.blk, uid()))
            rid[2_000_000_000] = self.at(clock, {**bg, "request_id": uid()})["request_id"]
            c2 = self.at(clock, SV.make_count(self.run_id, self.blk, uid()))
            clock[0] = t0 + 2_000_000_001
            c3 = self.at(clock, SV.make_count(self.run_id, self.blk, uid()))
            self.node.settle()
        self.assertIs(SV.time, time)
        recs = self.journal()
        seq = {x["request_id"]: x["seq"] for x in recs if x["event"] == "accept"}
        want = {"c1": (1_000_000_000, 1_500_000_000), "c2": (1_000_000_000, 1_500_000_000),
                "c3": (1_500_000_000, 2_000_000_000)}
        for name, c in (("c1", c1), ("c2", c2), ("c3", c3)):
            rec = next(x for x in recs if x["event"] == "count" and x["count_id"] == c["count_id"])
            first, last = (seq[rid[o]] for o in want[name])
            self.assertEqual((c["accepts"], rec["accepts"], rec["first_accept_seq"], rec["last_accept_seq"]),
                             (2, 2, first, last), name)
        self.assertTrue(all(x["ok"] for x in AD.count_check(recs)))

    def test_reject_for_an_invalid_request_id(self):
        for rid in ("nope", 123, None, "A" * 32, uid() + ":1"):
            r = send(self.node, {"type": "bg", "request_id": rid, **self.ids})
            self.assertEqual((r["status"], r["error"]), (400, "request_id"), rid)
        good = self.bg(uid() + ":007")
        self.assertEqual(good["status"], "ok")
        recs = self.journal()
        self.assertEqual([(x["kind"], x["reason"]) for x in recs if x["event"] == "reject"], [("bg", "request_id")] * 5)
        self.assertEqual([x["request_id"] for x in recs if x["event"] == "accept"], [good["request_id"]])
        self.assertFalse(any(str(x.get("request_id", "")).startswith("invalid:") for x in recs))
        self.assertEqual([x for x in recs if E.schema_problem(x, AD.SCHEMA_V38)], [])

    def test_reject_for_malformed_count_and_unknown_type(self):
        cid = uid()
        self.assertEqual(self.count(cid)["status"], "ok")
        cases = [(SV.make_count(self.run_id, self.blk, cid), 409, "count_id repeated"),
                 ({"type": "count", "run_id": self.run_id, "block": self.blk}, 400, "count keys"),
                 ({**SV.make_count(self.run_id, self.blk, uid()), "extra": 1}, 400, "count keys"),
                 (SV.make_count(self.run_id, "x", uid()), 400, "identifier is not 32 lowercase hex"),
                 ({"type": "delay", "request_id": "bad", "delay_ms": 5}, 400, "delay"),
                 ({"type": "observe"}, 400, "message type")]
        for msg, status, why in cases:
            r = send(self.node, msg)
            self.assertEqual((r["status"], r["error"]), (status, why), msg)
        recs = self.journal()
        self.assertEqual(sum(x["event"] == "count" for x in recs), 1)
        self.assertEqual([x["reason"] for x in recs if x["event"] == "reject"], [w for _, _, w in cases])
        self.assertEqual([x for x in recs if E.schema_problem(x, AD.SCHEMA_V38)], [])

    def test_a_request_arriving_at_the_count_mark_is_queued_after_the_count(self):
        """The read mark of count and its place in the writer's queue are taken under one lock.  A bg request that
        arrives while the count takes its mark (started here from inside the clock reading of the count) is read and
        queued after the count; so the writer counts before that later accept can prune the window, and the accept
        read 900 ms before the count stays counted (the review's mutant took the mark outside the lock: the later
        accept was written first and pruned it)."""
        t0 = 5_000_000_000
        state = {"now": t0 + 100_000_000, "hook": None}
        bg = {"type": "bg", **self.ids}
        done = threading.Event()

        def perf():
            hook, state["hook"] = state["hook"], None
            value = state["now"]
            if hook is not None:
                hook()
            return value

        def late_request():
            send(self.node, {**bg, "request_id": uid()})
            done.set()

        def hook():
            state["now"] = t0 + 1_600_000_000
            threading.Thread(target=late_request, daemon=True).start()
            done.wait(0.3)                 # with the lock held by the count the request cannot pass (it waits)

        clock = types.SimpleNamespace(perf_counter_ns=perf, sleep=time.sleep)
        with mock.patch.object(SV, "time", clock):
            m1 = {**bg, "request_id": uid()}
            first = self.node.handle(m1, SC.dumps_line(m1), None)
            first.after(True, state["now"])
            state["now"] = t0 + 1_000_000_000
            state["hook"] = hook
            msg = SV.make_count(self.run_id, self.blk, uid())
            out = self.node.handle(msg, SC.dumps_line(msg), None)
            out.after(True, state["now"])
            self.assertTrue(done.wait(10))
            self.node.settle()
        recs = self.journal()
        acc = [x for x in recs if x["event"] == "accept"]
        cnt = next(x for x in recs if x["event"] == "count")
        self.assertEqual([x["read_perf_ns"] for x in acc], [t0 + 100_000_000, t0 + 1_600_000_000])
        self.assertEqual((out.reply["accepts"], cnt["accepts"]), (1, 1))
        self.assertTrue(acc[0]["seq"] < cnt["seq"] < acc[1]["seq"])
        self.assertEqual([(x["ok"], x["window_ok"]) for x in AD.count_check(recs)], [(True, True)])

    def test_close_names_the_records_still_owed(self):
        """finish() writes close with owed = the records queued and not written (0 after a settled writer); a close
        with owed > 0 does not show the end of a horizon (adapter_v38.horizon_accepts)."""
        self.bg()
        c = self.count()
        self.node.finish()
        recs = records(one(self.dir, "service-*.jsonl"))
        self.assertEqual((recs[-1]["event"], recs[-1]["owed"]), ("close", 0))
        self.assertEqual([x for x in recs if E.schema_problem(x, AD.SCHEMA_V38)], [])
        ans = next(x for x in recs if x["event"] == "count_answer")
        close = dict(recs[-1], perf_ns=ans["replied_perf_ns"] + 2_000_000_000)
        base = [x for x in recs if x["event"] != "close"]
        self.assertIsNotNone(AD.horizon_accepts(base + [close], c["count_id"]))
        self.assertIsNone(AD.horizon_accepts(base + [dict(close, owed=2)], c["count_id"]))
        self.assertIsNone(AD.horizon_accepts(base + [{k: v for k, v in close.items() if k != "owed"}],
                                             c["count_id"]))

    def test_close_with_a_record_still_owed(self):
        with self.node.owed:
            self.node.pending[0] += 1                      # a record queued that the writer never writes
        with mock.patch.object(self.node, "settle", lambda timeout=2.0: False):
            self.node.finish()
        recs = records(one(self.dir, "service-*.jsonl"))
        self.assertEqual((recs[-1]["event"], recs[-1]["owed"]), ("close", 1))
        with self.node.owed:
            self.node.pending[0] -= 1

    def test_count_window_is_fixed_at_1000_ms(self):
        """A count record with another window fails count_check (window_ok) and the closed schema of 3.8."""
        self.bg()
        self.count()
        recs = self.journal()
        cnt = next(x for x in recs if x["event"] == "count")
        bad = dict(cnt, window_ns=500_000_000)
        other = [x if x is not cnt else bad for x in recs]
        res = AD.count_check(other)
        self.assertEqual([(x["ok"], x["window_ok"]) for x in res], [(False, False)])
        self.assertEqual(E.schema_problem(bad, AD.SCHEMA_V38), "field window_ns has a wrong type")

    def test_records_of_34_kept(self):
        rid = uid()
        self.assertEqual(send(self.node, {"type": "delay", "request_id": rid, "delay_ms": 20}), {"status": "ok"})
        self.bg(rid)
        recs = self.journal()
        acc = next(x for x in recs if x["event"] == "accept")
        ans = next(x for x in recs if x["event"] == "answer")
        self.assertEqual(set(acc) - set(COMMON), set(E.SCHEMA_V34["service"]["accept"][0]))
        self.assertEqual(set(ans) - set(COMMON), set(E.SCHEMA_V34["service"]["answer"][0]))
        self.assertEqual((ans["accept_seq"], ans["delay_ms"], ans["reply_written"]), (acc["seq"], 20, True))
        self.assertGreaterEqual(ans["held_ns"], 20_000_000)


# ====================================================================== templates and orders

class Templates38(unittest.TestCase):
    def test_templates_give_the_declared_ticks(self):
        pay = {n: f"p{n}" for n in (1, 2, 3)}
        att = {t: [(i["tick"], i["part"]) for i in CL.items_for(t, pay) if i["action"] == "attempt"]
               for t in CL.TEMPLATES}
        self.assertEqual(att, {"A": [(2, 1), (6, 2), (14, 3)], "B_running": [(2, 1), (6, 2), (16, 3)],
                               "B_completed": [(2, 1), (3, 2), (5, 3)]})
        probes = {t: [(i["tick"], i["part"]) for i in CL.items_for(t, pay) if i["action"] == "probe"]
                  for t in CL.TEMPLATES}
        self.assertEqual(probes["A"], [])
        for t in ("B_running", "B_completed"):
            self.assertEqual(probes[t], [(1, 1), (1, 2), (1, 3), (32, 1), (32, 2), (32, 3)])
        self.assertEqual({t: v["on_refusal"] for t, v in CL.TEMPLATES.items()},
                         {"A": "renew_once_and_repeat", "B_running": "none", "B_completed": "none"})
        self.assertFalse(any(i["action"] == "renew" for t in CL.TEMPLATES for i in CL.items_for(t, pay)))
        self.assertEqual(CL.LATE_PROBE_TICK * SC.PERIOD_MS, 3200)            # after the deadline of 3000 ms
        spec = CL.spec_for("A", "127.0.0.1:1", task_ids(uid(), uid()), uid(), pay)
        self.assertIsNone(CL.check_spec(spec))
        self.assertEqual(spec["tick_ms"], SC.PERIOD_MS)
        self.assertEqual(CL.check_spec({**spec, "on_refusal": "renew_always"}), "on_refusal")
        self.assertEqual(CL.check_spec({**spec, "items": [{"tick": 1, "action": "attempt", "part": 1}]}),
                         "item payload")

    def test_identifiers_and_payloads_of_equal_length(self):
        import run_controls_v3 as RC
        for _ in range(20):
            run, blk, sess = uid(), uid(), uid()
            a, b = task_ids(run, blk, sess), task_ids(run, blk, sess)
            self.assertEqual({len(v) for v in list(a.values()) + list(b.values())}, {32})
            self.assertTrue(all(AD.E.HEX32.fullmatch(v) for v in list(a.values()) + list(b.values())))
            pa, pb = CL.new_payloads(a), CL.new_payloads(b)
            self.assertEqual({len(x.encode("utf-8")) for x in list(pa.values()) + list(pb.values())},
                             {len(pa[1].encode("utf-8"))})
            nonce = "0123456789abcdef"
            self.assertEqual(CL.payload_v38(a, 2, nonce), RC.payload_text(a, 2, nonce))

    def test_balanced_orders_from_the_declared_seed(self):
        combos = [(o, p) for o in (("A", "B"), ("B", "A")) for p in (("A", "B"), ("B", "A"))]
        for n in (4, 12, 48):
            rows = CL.balanced_orders(20261225, n)
            got = collections.Counter((tuple(r["open_order"]), tuple(r["package_order"])) for r in rows)
            self.assertEqual(got, {c: n // 4 for c in combos})
            self.assertEqual(rows, CL.balanced_orders(20261225, n))
        self.assertNotEqual(CL.balanced_orders(1, 48), CL.balanced_orders(2, 48))
        for bad in ((1, 6), (1, 0), ("1", 4)):
            with self.assertRaises(ValueError):
                CL.balanced_orders(*bad)


# ====================================================================== side check

def package(run, blk, a_first_open: bool, a_first_in_package: bool, b_completed: bool, a_bytes=343, b_bytes=343,
            key_a=None, key_b=None):
    """An invented decision package of one block with the snapshot of the pilot at the decision (A: open and two parts;
    B: open, three probes, two or three parts)."""
    seq = iter(range(10, 100))
    opens = {}
    for s in (("A", "B") if a_first_open else ("B", "A")):
        opens[s] = next(seq)
    recs = {"A": [{"seq": opens["A"], "event": "open", "tick": None, "part": None, "status": 200, "payload_bytes": None}],
            "B": [{"seq": opens["B"], "event": "open", "tick": None, "part": None, "status": 200, "payload_bytes": None}]}
    for n in (1, 2, 3):
        recs["B"].append({"seq": next(seq), "event": "probe", "tick": None, "part": n, "status": 200,
                          "payload_bytes": None})
    for tick, part in ((2, 1), (6, 2)):
        recs["A"].append({"seq": next(seq), "event": "part", "tick": tick, "part": part, "status": 200,
                          "payload_bytes": a_bytes})
    for tick, part in (((2, 1), (3, 2), (5, 3)) if b_completed else ((2, 1), (6, 2))):
        recs["B"].append({"seq": next(seq), "event": "part", "tick": tick, "part": part, "status": 200,
                          "payload_bytes": b_bytes})
    keys = {"A": key_a or uid(), "B": key_b or uid()}
    order = ("A", "B") if a_first_in_package else ("B", "A")
    pkg = {"run_id": run, "block": blk, "decision_id": uid(), "forecast": None,
           "observe": {"clock_id": "recipient-000000000000", "observe_id": uid(), "observe_seq": 99,
                       "snapshot_sha256": "0" * 64},
           "tasks": [{"key": keys[s], "records": recs[s]} for s in order]}
    return pkg, keys


def plan(seed=20261225, n=48, **leak):
    run = uid()
    packages, sides = [], {}
    for i, row in enumerate(CL.balanced_orders(seed, n)):
        kw = dict(a_first_open=row["open_order"][0] == "A", a_first_in_package=row["package_order"][0] == "A",
                  b_completed=i % 2 == 1)
        kw.update({k: (v(i) if callable(v) else v) for k, v in leak.items()})
        pkg, keys = package(run, uid(), **kw)
        packages.append(pkg)
        sides.update({keys["A"]: "A", keys["B"]: "B"})
    return packages, sides


class SideCheck38(unittest.TestCase):
    def test_clean_plan_has_no_predictable_field(self):
        packages, sides = plan()
        res = SC38.check(packages, sides)
        self.assertTrue(res["ok"], res["side_predictable_fields"])
        self.assertEqual(res["side_predictable_fields"], [])
        self.assertEqual(res["fields"]["position"]["table"], {"0": {"A": 24, "B": 24}, "1": {"A": 24, "B": 24}})
        self.assertEqual(res["fields"]["open_rank"]["table"], {"0": {"A": 24, "B": 24}, "1": {"A": 24, "B": 24}})
        self.assertEqual(res["fields"]["key_length"]["table"], {"32": {"A": 48, "B": 48}})
        # B has more part records (a completed B has three): the proportions are compared, not the counts
        self.assertEqual(res["fields"]["part_bytes"]["table"], {"343": {"A": 96, "B": 120}})
        self.assertTrue(res["fields"]["part_bytes"]["balanced"])

    def test_leaks_are_found(self):
        cases = {
            "position": dict(a_first_in_package=True),
            "open_rank": dict(a_first_open=True),
            "part_bytes": dict(a_bytes=344),
            "key_length": dict(key_a=lambda i: uid()[:31]),
        }
        for field, leak in cases.items():
            res = SC38.check(*plan(**leak))
            self.assertFalse(res["ok"], field)
            self.assertIn(field, res["side_predictable_fields"], field)
            self.assertTrue(res["fields"][field]["fully_separating"], field)
        # a weaker leak: A first in the package in 30 of 48 blocks (not separating, still predictable)
        packages, sides = plan()
        moved = 0
        for p in packages:
            if moved < 6 and sides[p["tasks"][0]["key"]] == "B":
                p["tasks"].reverse()
                moved += 1
        res = SC38.check(packages, sides)
        self.assertEqual(res["side_predictable_fields"], ["position"])
        self.assertFalse(res["fields"]["position"]["fully_separating"])
        # key form, a repeated key, a key missing from the closed table
        res = SC38.check(*plan(key_a=lambda i: uid().upper()))
        self.assertIn("key_form", res["side_predictable_fields"])
        packages, sides = plan()
        packages[1]["tasks"][0]["key"] = packages[0]["tasks"][0]["key"]
        res = SC38.check(packages, sides)
        self.assertEqual(res["repeated_keys"], [packages[0]["tasks"][0]["key"]])
        self.assertFalse(res["ok"])
        packages, sides = plan()
        del sides[packages[3]["tasks"][1]["key"]]
        res = SC38.check(packages, sides)
        self.assertFalse(res["ok"])
        self.assertEqual(len(res["packages_without_one_task_per_side"]), 1)

    def test_command_line(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            for name, (packages, sides), code in (("clean", plan(), 0), ("leak", plan(a_bytes=344), 1)):
                (d / f"{name}.json").write_text(json.dumps({"packages": packages, "sides": sides}), encoding="utf-8")
                r = subprocess.run(PY + [str(STAND / "sidecheck_v38.py"), str(d / f"{name}.json"), "--out",
                                         str(d / f"{name}.out.json")], capture_output=True, env=ENV, timeout=120,
                                   cwd=str(d))
                self.assertEqual(r.returncode, code, r.stderr.decode("utf-8", "replace"))
                self.assertEqual(json.loads((d / f"{name}.out.json").read_text(encoding="utf-8"))["ok"], code == 0)
            (d / "bad.json").write_text("{}", encoding="utf-8")
            r = subprocess.run(PY + [str(STAND / "sidecheck_v38.py"), str(d / "bad.json")], capture_output=True,
                               env=ENV, timeout=120, cwd=str(d))
            self.assertEqual(r.returncode, 2)

    def test_package_from_observe_carries_keys_not_identifiers(self):
        run, blk = uid(), uid()
        a, b = task_ids(run, blk), task_ids(run, blk)
        reply = {"clock_id": "recipient-000000000000", "observe_id": uid(), "observe_seq": 9, "snapshot_sha256": "1" * 64,
                 "tasks": [{**{k: ids[k] for k in ("session", "task", "operation")},
                            "records": [{"seq": n, "event": "open", "tick": None, "part": None, "status": 200,
                                         "payload_bytes": None}]} for n, ids in ((3, a), (4, b))]}
        keys = {a["task"]: uid(), b["task"]: uid()}
        pkg = SC38.package_from_observe(run, blk, uid(), reply, keys, [b["task"], a["task"]])
        self.assertEqual([t["key"] for t in pkg["tasks"]], [keys[b["task"]], keys[a["task"]]])
        text = json.dumps(pkg)
        for ids in (a, b):
            for f in ("session", "task", "operation"):
                self.assertNotIn(ids[f], text)
        self.assertEqual(len(SC38.package_sha256(pkg)), 64)
        with self.assertRaises(ValueError):
            SC38.package_from_observe(run, blk, uid(), reply, keys, [a["task"]])


# ====================================================================== processes

class Procs:
    """Processes of one test, started by absolute path with the test's temporary directory as working directory; every
    one still running at the clean-up is killed."""

    def __init__(self, tc, cwd):
        self.items = []
        self.cwd = str(cwd)
        tc.addCleanup(self.cleanup)

    def start(self, script, *args):
        p = subprocess.Popen(PY + [str(STAND / script), *map(str, args)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, encoding="utf-8", env=ENV, cwd=self.cwd)
        self.items.append(p)
        return p

    @staticmethod
    def line(p, timeout=20.0) -> str:
        box = []
        th = threading.Thread(target=lambda: box.append(p.stdout.readline()), daemon=True)
        th.start()
        th.join(timeout)
        return box[0].strip() if box else ""

    def node(self, script, *args):
        p = self.start(script, *args)
        line = self.line(p)
        if not line.startswith("READY "):
            raise AssertionError(f"{script} did not start: {line!r} {p.stderr.read() if p.poll() is not None else ''}")
        return p, (SC.LOCAL_HOST, int(line.split()[1]))

    def client(self, script, journal, spec):
        p = self.start(script, "--journal", journal, "--mode", MODE, "--host-label", SC.LOOPBACK_LABEL)
        p.stdin.write(json.dumps(spec) + "\n")
        p.stdin.flush()
        line = self.line(p)
        if line != "READY":
            raise AssertionError(f"{script} did not start: {line!r}")
        return p

    @staticmethod
    def go(*ps):
        for p in ps:
            p.stdin.write("GO\n")
            p.stdin.flush()
            p.stdin.close()

    def cleanup(self):
        for p in self.items:
            if p.poll() is None:
                p.kill()
        for p in self.items:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            for f in (p.stdin, p.stdout, p.stderr):
                try:
                    if f is not None:
                        f.close()
                except OSError:
                    pass


def wait_for(pred, timeout=10.0, step=0.01):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        v = pred()
        if v:
            return v
        time.sleep(step)
    raise AssertionError("condition not reached in time")


def task_events(recs, ids, events):
    return [x for x in recs if x["event"] in events and key5(x) == key5(ids)]


@unittest.skipUnless(LIVE, SKIP_LIVE)
class Executor38(Format38, unittest.TestCase):
    """The executor in this process against a recipient_v38 process."""

    def setUp(self):
        super().setUp()
        self.procs = Procs(self, self.dir)
        (self.dir / "journals").mkdir()
        self.rp, self.raddr = self.procs.node("recipient_v38.py", "--mode", MODE, "--journal-dir", self.dir / "journals",
                                              "--host-label", SC.LOOPBACK_LABEL)
        j = SC.Journal(self.dir / "executor-000000000001.jsonl", "executor", MODE, host_label=SC.LOOPBACK_LABEL,
                       decide_program=EX.DECIDE_PROGRAM, decide_sha256=EX.decide_program_sha256())
        self.addCleanup(j.finish)
        self.ex = EX.Executor(j, self.raddr, SC.LOOPBACK_LABEL)
        self.run_id, self.blk, sess = uid(), uid(), uid()
        self.A, self.B = task_ids(self.run_id, self.blk, sess), task_ids(self.run_id, self.blk, sess)
        for ids in (self.A, self.B):
            r = SC.call(self.raddr, {"type": "open", **ids, "operation_type": "deliver-3-parts", "lease": uid()})
            self.assertEqual(r["status"], 200)
        self.keys = {"A": uid(), "B": uid()}

    def tearDown(self):
        self.assertEqual(SC.call(self.raddr, {"type": "stop"}), {"status": 200})
        self.rp.wait(timeout=15)
        self.assertEqual(self.rp.returncode, 0)

    def apply(self, policy, load, phase_a, phase_b, did=None, tasks=("A", "B")):
        ids = {"A": self.A, "B": self.B}
        return {"type": "apply", "run_id": self.run_id, "block": self.blk, "decision_id": did or uid(), "policy": policy,
                "load_permille": load,
                "tasks": [{"key": self.keys[s], **{f: ids[s][f] for f in ("session", "task", "operation")},
                           "phase": {"A": phase_a, "B": phase_b}[s]} for s in tasks]}

    def rotations(self):
        return [x for x in records(one(self.dir / "journals", "recipient-*.jsonl")) if x["event"] == "rotation"]

    def test_decide_is_the_unchanged_function_of_loop_v35(self):
        self.assertIs(EX.LP, LP)
        frozen = json.loads((PILOT / "freeze76.json").read_text(encoding="utf-8"))
        entry = next(e for e in frozen["entries"] if e["path"].endswith("common/stand/loop_v35.py"))
        self.assertEqual(EX.DECIDE_SHA256, entry["sha256"])
        self.assertEqual(EX.decide_program_sha256(), entry["sha256"])

    def test_apply_calls_decide_and_rotates_only_for_switch_variant(self):
        # expected actions written out, not computed by decide (threshold 500 permille)
        cases = [("control_no_change", 800, "active", "active", ("no_change", "no_change")),
                 ("direct_rule", 800, None, None, ("switch_variant", "switch_variant")),
                 ("direct_rule", 499, None, None, ("no_change", "no_change")),
                 ("phase_rule", 800, "active", "quiet", ("switch_variant", "no_change")),
                 ("phase_rule", 300, "active", "active", ("no_change", "no_change")),
                 ("reference_phase", 500, "quiet", "active", ("no_change", "switch_variant")),
                 ("phase_rule", 800, None, "active", ("no_change", "switch_variant"))]
        rotated = 0
        for policy, load, pa, pb, want in cases:
            msg = self.apply(policy, load, pa, pb)
            with mock.patch.object(LP, "decide", wraps=LP.decide) as m:
                r = send(self.ex, msg)
            self.assertEqual(m.call_args_list, [mock.call(policy, load, pa), mock.call(policy, load, pb)])
            self.assertEqual(r["status"], "ok", r)
            self.assertEqual([x["action"] for x in r["results"]], list(want))
            self.assertEqual([x["confirmed"] for x in r["results"]],
                             [True if a == "switch_variant" else None for a in want])
            mine = [x for x in self.rotations() if x["decision_id"] == msg["decision_id"]]
            self.assertEqual(sorted(x["task"] for x in mine),
                             sorted(t["task"] for t, a in zip(msg["tasks"], want) if a == "switch_variant"))
            rotated += want.count("switch_variant")
        self.assertEqual(len(self.rotations()), rotated)
        recs = records(self.ex.j.path)
        self.assertEqual([x for x in recs if E.schema_problem(x, AD.LOOP_SCHEMA_V38)], [])
        res = AD.rotation_binding(recs, records(one(self.dir / "journals", "recipient-*.jsonl")))
        bind = res["bindings"]
        self.assertEqual(len(bind), rotated)
        self.assertTrue(all(b["rotation"] and b["confirmed"] and b["rotation_seq_matches"] for b in bind))
        self.assertEqual(res["unbound_rotations"], [])
        ap = [x for x in recs if x["event"] == "apply_received"]
        self.assertEqual([[a["action"] for a in x["actions"]] for x in ap], [list(c[4]) for c in cases])

    def test_unconfirmed_rotation_is_an_error(self):
        did = uid()
        first = send(self.ex, self.apply("direct_rule", 800, None, None, did=did, tasks=("A",)))
        self.assertEqual(first["status"], "ok")
        again = send(self.ex, self.apply("direct_rule", 800, None, None, did=did, tasks=("A",)))   # repeated decision
        self.assertEqual((again["status"], again["error"]), (502, "recipient did not confirm the rotation"))
        self.assertEqual(again["results"][0]["confirmed"], False)
        ghost = self.apply("direct_rule", 800, None, None, tasks=("A",))
        ghost["tasks"][0]["task"] = uid()                                                       # a task not opened
        r = send(self.ex, ghost)
        self.assertEqual(r["status"], 502)
        applied = [x for x in records(self.ex.j.path) if x["event"] == "action_applied"]
        self.assertEqual([(x["confirmed"], x["reply_status"]) for x in applied], [(True, 200), (False, 409),
                                                                                  (False, 404)])
        self.assertEqual(len(self.rotations()), 1)

    def test_malformed_apply_rejected(self):
        good = self.apply("direct_rule", 800, None, None)
        cases = [({k: v for k, v in good.items() if k != "policy"}, "apply keys"),
                 ({**good, "policy": "always"}, "policy"),
                 ({**good, "load_permille": -1}, "load_permille"),
                 ({**good, "load_permille": True}, "load_permille"),
                 ({**good, "tasks": good["tasks"] * 2}, "tasks: one or two"),
                 ({**good, "tasks": [good["tasks"][0], good["tasks"][0]]}, "task repeated"),
                 ({**good, "tasks": [{**good["tasks"][0], "phase": "busy"}]}, "phase"),
                 ({**good, "decision_id": "x"}, "identifier is not 32 lowercase hex"),
                 ({"type": "decide"}, "message type")]
        for msg, why in cases:
            r = send(self.ex, msg)
            self.assertEqual((r["status"], r["error"]), (400, why), msg)
        recs = records(self.ex.j.path)
        self.assertEqual([x["reason"] for x in recs if x["event"] == "reject"], [w for _, w in cases])
        self.assertFalse(any(x["event"] in ("rotate_sent", "apply_received") for x in recs))
        self.assertEqual(self.rotations(), [])


@unittest.skipUnless(LIVE, SKIP_LIVE)
class ExecutorOrder38(Format38, unittest.TestCase):
    """The executor in this process against a stand-in recipient served by stand_common_v3.serve in this process."""

    def test_rotate_sent_is_written_before_the_line_leaves(self):
        """When the recipient reads a rotate line, the executor journal already holds rotate_sent with the SHA-256 of
        that very line (the review's mutant wrote it after the reply)."""
        jpath = self.dir / "executor-000000000002.jsonl"
        seen = []

        def handle(msg, raw, server):
            sent = [x for x in records(jpath) if x["event"] == "rotate_sent"]
            seen.append(bool(sent) and sent[-1]["message_sha256"] == SC.sha256_text(raw)
                        and sent[-1]["task"] == msg.get("task"))
            return {"status": 200, **{k: msg[k] for k in AD.KEY}, "decision_id": msg["decision_id"],
                    "clock_id": "recipient-000000000000", "rotation_seq": 7 + len(seen)}

        with contextlib.redirect_stdout(io.StringIO()):
            server = SC.serve((SC.LOCAL_HOST, 0), handle)
        th = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        j = SC.Journal(jpath, "executor", MODE, host_label=SC.LOOPBACK_LABEL, decide_program=EX.DECIDE_PROGRAM,
                       decide_sha256=EX.decide_program_sha256())
        self.addCleanup(j.finish)
        ex = EX.Executor(j, (SC.LOCAL_HOST, server.server_address[1]), SC.LOOPBACK_LABEL)
        run, blk, sess = uid(), uid(), uid()
        ids = [task_ids(run, blk, sess), task_ids(run, blk, sess)]
        msg = {"type": "apply", "run_id": run, "block": blk, "decision_id": uid(), "policy": "direct_rule",
               "load_permille": 800, "tasks": [{"key": uid(), **{f: t[f] for f in ("session", "task", "operation")},
                                                 "phase": None} for t in ids]}
        r = send(ex, msg)
        self.assertEqual((r["status"], [x["confirmed"] for x in r["results"]]), ("ok", [True, True]))
        self.assertEqual(seen, [True, True])


class Refusal38(unittest.TestCase):
    """Start-up refusals on copies of the stand programs in a temporary directory (the files of the branch are only
    read): the executor refuses a loop_v35.py other than the frozen one, adapter_v38 refuses a changed base."""

    def copy_stand(self, d) -> Path:
        dst = Path(d).resolve() / "stand"
        dst.mkdir()
        for p in STAND.glob("*.py"):
            shutil.copy2(p, dst / p.name)
        return dst

    def test_executor_refuses_a_changed_loop_v35(self):
        with tempfile.TemporaryDirectory() as d:
            st = self.copy_stand(d)
            jd = Path(d) / "loop"
            jd.mkdir()
            with open(st / "loop_v35.py", "ab") as f:
                f.write(b"#")
            r = subprocess.run(PY + [str(st / "executor_v38.py"), "--mode", MODE, "--journal-dir", str(jd),
                                     "--recipient", "127.0.0.1:9"], capture_output=True, env=ENV, timeout=120, cwd=d)
            self.assertEqual(r.returncode, 2, r.stderr.decode("utf-8", "replace"))
            self.assertIn("REFUSED: loop_v35.py has SHA-256", r.stderr.decode("utf-8", "replace"))
            self.assertEqual(list(jd.iterdir()), [])
            self.assertEqual(list(Path(d).rglob("__pycache__")), [])

    def test_executor_names_loop_v35_imported_from_another_file(self):
        with tempfile.TemporaryDirectory() as d:
            st = self.copy_stand(d)
            other = Path(d).resolve() / "other"
            other.mkdir()
            shutil.copy2(STAND / "loop_v35.py", other / "loop_v35.py")     # same bytes, another file
            code = ("import sys; sys.path[:0] = [sys.argv[1], sys.argv[2]]; import executor_v38 as X; "
                    "print(X.decide_program_problem())")
            r = subprocess.run(PY + ["-I", "-c", code, str(other), str(st)], capture_output=True, timeout=120, cwd=d)
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
            self.assertIn("imported from another file", r.stdout.decode("utf-8"))
            code = "import sys; sys.path.insert(0, sys.argv[1]); import executor_v38 as X; print(X.decide_program_problem())"
            r = subprocess.run(PY + ["-I", "-c", code, str(st)], capture_output=True, timeout=120, cwd=d)
            self.assertEqual(r.stdout.decode("utf-8").strip(), "None")

    def test_adapter_refuses_a_changed_base(self):
        code = "import sys; sys.path.insert(0, sys.argv[1]); import adapter_v38"
        with tempfile.TemporaryDirectory() as d:
            st = self.copy_stand(d)
            r = subprocess.run(PY + ["-I", "-c", code, str(st)], capture_output=True, timeout=120, cwd=d)
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))     # the unchanged copy imports
            with open(st / "evaluate_v3.py", "ab") as f:
                f.write(b"#")
            r = subprocess.run(PY + ["-I", "-c", code, str(st)], capture_output=True, timeout=120, cwd=d)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("Refused: evaluate_v3.py: SHA-256 differs", r.stderr.decode("utf-8", "replace"))
            self.assertEqual(list(Path(d).rglob("__pycache__")), [])


@unittest.skipUnless(LIVE, SKIP_LIVE)
class Live38(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.dir = Path(td.name)
        self.procs = Procs(self, self.dir)

    def test_messages_of_34_recorded_as_by_recipient_v3(self):
        """The same messages of version 3.4 to the recipient of 3.4 (node_v3.py) and to recipient_v38: the same records
        with the same fields (heartbeats, start and close aside; rejects without message_sha256) and the same
        replies.  recipient_v38 adds one record 'line' per received line that is not a service message (stage 2,
        part 3: the registration of PILOT132.md, items 2-3), written after the record the line produced; those are
        compared apart: bound to the task the line names when it is opened, unbound otherwise."""
        dirs = {v: self.dir / v for v in ("v34", "v38")}
        addr = {}
        for v, d in dirs.items():
            d.mkdir()
            script = ("node_v3.py", "--role", "recipient") if v == "v34" else ("recipient_v38.py",)
            p, addr[v] = self.procs.node(*script, "--mode", MODE, "--journal-dir", d, "--host-label", SC.LOOPBACK_LABEL)
        run, blk, sess = uid(), uid(), uid()
        a, b = task_ids(run, blk, sess), task_ids(run, blk, sess)
        la, lb, wrong = uid(), uid(), uid()
        script = [{"type": "open", **a, "operation_type": "deliver-3-parts", "lease": la},
                  {"type": "open", **b, "operation_type": "deliver-3-parts", "lease": lb},
                  {"type": "probe", **a, "part": 1, "probe_id": f"{a['task']}:1"},
                  {"type": "attempt", **a, "tick": 2, "part": 1, "lease": la, "payload": "one"},
                  {"type": "attempt", **a, "tick": 6, "part": 2, "lease": wrong, "payload": "two"},
                  {"type": "renew", **a, "tick": 6},
                  "attempt-with-new-lease",
                  {"type": "attempt", **b, "tick": 2, "part": 1, "lease": lb, "payload": "b1"},
                  {"type": "open", **a, "operation_type": "deliver-3-parts", "lease": uid()},
                  {"type": "attempt", **task_ids(run, blk), "tick": 2, "part": 1, "lease": la, "payload": "x"},
                  {"type": "attempt", **a, "tick": 2, "part": 7, "lease": la, "payload": "x"},
                  {"type": "open", **a, "operation_type": "deliver-3-parts"},
                  {"type": "alive", "run_id": run, "block": blk, "probe_id": uid()},
                  {"type": "bogus"}]
        replies = {}
        for v in dirs:
            out, lease = [], None
            for m in script:
                if m == "attempt-with-new-lease":
                    m = {"type": "attempt", **a, "tick": 6, "part": 2, "lease": lease, "payload": "two"}
                r = SC.call(addr[v], m)
                lease = r.get("lease", lease)
                # values of one process (clock, lease, readings, seq numbers between heartbeats) are left out
                out.append({k: x for k, x in r.items() if k not in ("clock_id", "lease", "open_mono_ns", "ack_seq",
                                                                     "alive_seq")})
            replies[v] = out
            self.assertEqual(SC.call(addr[v], {"type": "stop"}), {"status": 200})
        self.assertEqual(replies["v34"], replies["v38"])
        for p in self.procs.items:
            self.assertEqual(p.wait(timeout=15), 0)

        def norm(path):
            out = []
            for r in records(path):
                if r["event"] in ("heartbeat", "deadline_covered", "start", "close", "line"):
                    continue
                x = {k: v for k, v in r.items() if k not in COMMON}
                if r["event"] == "reject":
                    x.pop("message_sha256", None)
                out.append((r["event"], x))
            return out

        got = {v: norm(one(d, "recipient-*.jsonl")) for v, d in dirs.items()}
        self.assertEqual(got["v34"], got["v38"])
        self.assertEqual([e for e, _ in got["v38"]], ["open", "open", "probe", "part", "refusal", "renewal", "part",
                                                      "part", "reject", "reject", "reject", "reject", "alive_probe",
                                                      "reject"])
        starts = {v: records(one(d, "recipient-*.jsonl"))[0] for v, d in dirs.items()}
        self.assertEqual(set(starts["v34"]), set(starts["v38"]))
        self.assertEqual((starts["v34"]["journal_format"], starts["v38"]["journal_format"]), ("stand-v3.4", "stand-v3.8"))
        # the line records of 3.8: none for the service messages (open, alive), one for every other line, each after
        # the record it produced; bound for the probe, attempts and renewal of a and b and for the refused part 7 of
        # a, unbound for the attempt of a task that is not open and for the message of an unknown type
        rj = records(one(dirs["v38"], "recipient-*.jsonl"))
        by_seq = {x["seq"]: x for x in rj}
        lines = [x for x in rj if x["event"] == "line"]
        self.assertEqual([(x["bound"], x.get("task")) for x in lines],
                         [(True, a["task"])] * 5 + [(True, b["task"]), (False, None), (True, a["task"]),
                                                    (False, None)])
        self.assertEqual([by_seq[x["record_seq"]]["event"] for x in lines],
                         ["probe", "part", "refusal", "renewal", "part", "part", "reject", "reject", "reject"])
        self.assertTrue(all(x["record_seq"] < x["seq"] and x["lf"] is True for x in lines))
        sent = [m for m in script if m == "attempt-with-new-lease" or m.get("type") not in ("open", "alive")]
        self.assertEqual(len(sent), len(lines))
        self.assertEqual([x for x in rj if E.schema_problem(x, AD.SCHEMA_V38)], [])

    def test_messages_of_34_recorded_as_by_service_v3(self):
        """The same messages of version 3.4 (delay, bg of the planned and the unplanned form, bg with keys that are not
        keys, cut) to the service of 3.4 (node_v3.py) and to service_v38: the same records with the same fields and
        the same replies (readings and the digests of the cut left out)."""
        dirs = {v: self.dir / v for v in ("v34", "v38")}
        addr = {}
        for v, d in dirs.items():
            d.mkdir()
            script = ("node_v3.py", "--role", "service") if v == "v34" else ("service_v38.py",)
            p, addr[v] = self.procs.node(*script, "--mode", MODE, "--journal-dir", d, "--host-label", SC.LOOPBACK_LABEL)
        ids = task_ids(uid(), uid())
        r1, r2, r3, r4 = uid(), uid(), ids["task"] + ":007", uid()
        script = [{"type": "delay", "request_id": r1, "delay_ms": 20},
                  {"type": "bg", "request_id": r1, **ids},
                  {"type": "bg", "request_id": r2, **ids},
                  {"type": "bg", "request_id": r3, **ids},
                  {"type": "bg", "request_id": r4, **{**ids, "session": "s", "task": 7}},
                  {"type": "cut", "run_id": ids["run_id"], "block": ids["block"], "cut_id": uid()}]
        replies = {}
        for v in dirs:
            out = []
            for m in script:
                r = SC.call(addr[v], m)
                out.append({k: x for k, x in r.items() if k not in ("clock_id", "cut_seq", "from_bytes", "to_bytes",
                                                                     "previous_chain_sha256", "chain_sha256")})
            replies[v] = out
            self.assertEqual(SC.call(addr[v], {"type": "stop"}), {"status": "ok"})
        self.assertEqual(replies["v34"], replies["v38"])
        for p in self.procs.items:
            self.assertEqual(p.wait(timeout=15), 0)

        def norm(path):
            """Records without readings; an answer is queued only after its reply left, so the order of an answer and
            the next accept is not fixed: the records are compared as a sorted list, accept_seq by its target.  The
            close of 3.8 carries owed (records still owed at the close, here 0), which 3.4 does not record, and 3.8
            writes process_time after a cut (compared apart)."""
            recs = records(path)
            by_seq = {r["seq"]: r for r in recs}
            out = []
            for r in recs:
                if r["event"] in ("start", "process_time"):
                    continue
                x = {k: v for k, v in r.items() if k not in COMMON + ("read_perf_ns", "held_ns", "replied_perf_ns")}
                if r["event"] == "close" and "owed" in x:
                    self.assertEqual(x.pop("owed"), 0)
                if r["event"] == "answer":
                    a = by_seq[x.pop("accept_seq")]
                    self.assertEqual((a["event"], a["request_id"]), ("accept", r["request_id"]))
                out.append(json.dumps([r["event"], x], sort_keys=True))
            return sorted(out)

        got = {v: norm(one(d, "service-*.jsonl")) for v, d in dirs.items()}
        self.assertEqual(got["v34"], got["v38"])
        ev = collections.Counter(json.loads(x)[0] for x in got["v38"])
        self.assertEqual(ev, {"delay_set": 1, "accept": 4, "answer": 4, "cut": 1, "close": 1})
        rows = [json.loads(x) for x in got["v38"]]
        self.assertEqual({x["request_id"]: x["delay_ms"] for e, x in rows if e == "answer"}, {r1: 20, r2: 0, r3: 0, r4: 0})
        self.assertEqual({x["request_id"]: (x["session"], x["task"]) for e, x in rows if e == "accept"},
                         {r1: (ids["session"], ids["task"]), r2: (ids["session"], ids["task"]),
                          r3: (ids["session"], ids["task"]), r4: (None, None)})
        # 3.8: the CPU time of the process right after the start record (every key null; the review of part 3) and
        # after the cut (PILOT76.md, sec. 5), naming the cut
        sj = records(one(dirs["v38"], "service-*.jsonl"))
        cut = next(x for x in sj if x["event"] == "cut")
        pt = [x for x in sj if x["event"] == "process_time"]
        self.assertEqual([(x["cut_seq"], x["cut_id"], x["block"], x["run_id"]) for x in pt],
                         [(None, None, None, None), (cut["seq"], cut["cut_id"], cut["block"], cut["run_id"])])
        self.assertEqual((sj[0]["event"], pt[0]["seq"]), ("start", 2))
        self.assertTrue(pt[1]["seq"] > cut["seq"] and pt[1]["process_time_ns"] >= pt[0]["process_time_ns"] >= 0
                        and pt[1]["resolution_ns"] >= 1)
        self.assertEqual([x for x in sj if E.schema_problem(x, AD.SCHEMA_V38)], [])

    def test_clients_follow_their_templates_and_their_reaction_to_410(self):
        """Three tasks of one block: A rotated before its part 2 and again before its part 3 (it renews once only);
        B_running rotated before its part 3 (no renewal); B_completed rotated after its part 3 (nothing follows)."""
        jd = self.dir / "journals"
        jd.mkdir()
        rp, raddr = self.procs.node("recipient_v38.py", "--mode", MODE, "--journal-dir", jd, "--host-label",
                                    SC.LOOPBACK_LABEL)
        run, blk, sess = uid(), uid(), uid()
        ids = {t: task_ids(run, blk, sess) for t in ("A", "B_running", "B_completed")}
        pays = {t: CL.new_payloads(ids[t]) for t in ids}
        clients = {}
        for t in ids:
            lease = uid()
            self.assertEqual(SC.call(raddr, {"type": "open", **ids[t], "operation_type": "deliver-3-parts",
                                             "lease": lease})["status"], 200)
            clients[t] = self.procs.client("client_v38.py", jd / f"client-{ids[t]['task']}.jsonl",
                                           CL.spec_for(t, SC.format_addr(raddr), ids[t], lease, pays[t]))
        self.procs.go(*clients.values())
        rj = lambda: records(one(jd, "recipient-*.jsonl"))   # noqa: E731
        parts = lambda t: [x["part"] for x in task_events(rj(), ids[t], ("part",))]   # noqa: E731
        wait_for(lambda: parts("A") == [1])
        self.assertEqual(SC.call(raddr, RV.make_rotate(ids["A"], uid()))["status"], 200)
        wait_for(lambda: parts("A") == [1, 2])
        self.assertEqual(SC.call(raddr, RV.make_rotate(ids["A"], uid()))["status"], 200)
        wait_for(lambda: parts("B_running") == [1, 2])
        self.assertEqual(SC.call(raddr, RV.make_rotate(ids["B_running"], uid()))["status"], 200)
        wait_for(lambda: parts("B_completed") == [1, 2, 3])
        self.assertEqual(SC.call(raddr, RV.make_rotate(ids["B_completed"], uid()))["status"], 200)
        for t, p in clients.items():
            self.assertEqual(p.wait(timeout=30), 0, t)
            self.assertTrue(p.stdout.read().startswith("DONE "), t)
        recs = rj()
        lease = {t: AD.lease_summary(recs, key5(ids[t])) for t in ids}
        self.assertEqual([(x["tick"], x["part"]) for x in lease["A"]["refusals"]], [(6, 2), (14, 3)])
        self.assertEqual([x["tick"] for x in lease["A"]["renewals"]], [6])
        self.assertEqual([(x["tick"], x["part"]) for x in lease["A"]["parts"]], [(2, 1), (6, 2)])
        self.assertEqual(lease["A"]["refusals"][0]["accepted_after"], lease["A"]["parts"][1]["seq"])
        self.assertIsNone(lease["A"]["refusals"][1]["accepted_after"])
        self.assertEqual(([(x["tick"], x["part"]) for x in lease["B_running"]["refusals"]],
                          lease["B_running"]["renewals"]), ([(16, 3)], []))
        self.assertEqual([(x["tick"], x["part"]) for x in lease["B_running"]["parts"]], [(2, 1), (6, 2)])
        self.assertEqual((lease["B_completed"]["refusals"], lease["B_completed"]["renewals"]), ([], []))
        self.assertEqual([(x["tick"], x["part"]) for x in lease["B_completed"]["parts"]], [(2, 1), (3, 2), (5, 3)])
        for t in ("B_running", "B_completed"):
            self.assertEqual(len(task_events(recs, ids[t], ("probe",))), 6, t)
        self.assertEqual(task_events(recs, ids["A"], ("probe",)), [])
        # the client journals: the records of 3.4, the declared ticks, the renewal and the repetition of A
        sends = {}
        for t in ids:
            cj = records(jd / f"client-{ids[t]['task']}.jsonl")
            self.assertEqual([x for x in cj if E.schema_problem(x, AD.SCHEMA_V38)], [], t)
            sends[t] = [(x["action"], x["tick"], x["part"]) for x in cj if x["event"] == "send"]
            self.assertEqual(cj[0]["journal_format"], "stand-v3.8")
        self.assertEqual(sends["A"], [("attempt", 2, 1), ("attempt", 6, 2), ("renew", 6, None), ("attempt", 6, 2),
                                      ("attempt", 14, 3)])
        self.assertEqual([s for s in sends["B_running"] if s[0] == "attempt"], [("attempt", 2, 1), ("attempt", 6, 2),
                                                                                 ("attempt", 16, 3)])
        self.assertEqual(SC.call(raddr, {"type": "stop"}), {"status": 200})
        self.assertEqual(rp.wait(timeout=15), 0)

    def test_background_client_keeps_its_declared_rate(self):
        jd, bd = self.dir / "journals", self.dir / "background"
        jd.mkdir()
        bd.mkdir()
        sp, saddr = self.procs.node("service_v38.py", "--mode", MODE, "--journal-dir", jd, "--host-label",
                                    SC.LOOPBACK_LABEL)
        ids = task_ids(uid(), uid())
        spec = {"service": SC.format_addr(saddr), "ids": ids, "rate_per_s": 50, "duration_ms": 600}
        self.assertEqual(BG.schedule(50, 600), (20_000_000, 30))
        self.assertEqual(BG.schedule(3, 1000), (333_333_333, 4))
        self.assertEqual(BG.check_spec({**spec, "rate_per_s": 0}), "rate_per_s")
        self.assertEqual(BG.check_spec({**spec, "ids": {**ids, "task": "x"}}), "ids")
        bp = self.procs.client("background_v38.py", bd / "background-1.jsonl", spec)
        self.procs.go(bp)
        self.assertEqual(bp.wait(timeout=30), 0)
        self.assertTrue(bp.stdout.read().startswith("DONE "))
        self.assertEqual(SC.call(saddr, {"type": "stop"}), {"status": "ok"})
        self.assertEqual(sp.wait(timeout=15), 0)
        bj = records(bd / "background-1.jsonl")
        self.assertEqual([x for x in bj if E.schema_problem(x, AD.BACKGROUND_SCHEMA_V38)], [])
        ready = next(x for x in bj if x["event"] == "ready")
        self.assertEqual((ready["period_ns"], ready["requests_planned"]), (20_000_000, 30))
        go = next(x for x in bj if x["event"] == "go")
        req = sorted((x for x in bj if x["event"] == "request"), key=lambda x: x["k"])
        self.assertEqual([x["k"] for x in req], list(range(1, 31)))
        self.assertEqual([x["scheduled_perf_ns"] - go["perf_ns"] for x in req], [k * 20_000_000 for k in range(30)])
        self.assertTrue(all(x["status"] == "ok" and x["sent_perf_ns"] >= x["scheduled_perf_ns"] for x in req))
        done = bj[-1]
        self.assertEqual((done["event"], done["requests_sent"], done["requests_ok"]), ("done", 30, 30))
        sj = records(one(jd, "service-*.jsonl"))
        acc = [x for x in sj if x["event"] == "accept"]
        self.assertEqual(sorted(x["request_id"] for x in acc), sorted(x["request_id"] for x in req))
        self.assertTrue(all(key5(x) == key5(ids) for x in acc))


# ====================================================================== reader of v3.8 journals

class Adapter38(Format38, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.ev = self.dir / "ev"
        (self.ev / "journals").mkdir(parents=True)
        rec = RV.Recipient(self.ev / "journals", MODE, label=SC.LOOPBACK_LABEL)
        rec.open_journal(0)
        srv = SV.Service(self.ev / "journals", MODE, label=SC.LOOPBACK_LABEL)
        srv.open_journal(0)
        wt = threading.Thread(target=srv.writer, daemon=True)
        wt.start()
        run, blk = uid(), uid()
        self.A = task_ids(run, blk)
        lease = uid()
        send(rec, {"type": "open", **self.A, "operation_type": "deliver-3-parts", "lease": lease})
        send(rec, {"type": "attempt", **self.A, "tick": 2, "part": 1, "lease": lease, "payload": "x"})
        send(rec, RV.make_rotate(self.A, uid()))
        send(rec, {"type": "attempt", **self.A, "tick": 6, "part": 2, "lease": lease, "payload": "y"})
        send(rec, RV.make_observe(run, blk, uid()))
        send(rec, {"type": "bogus"})
        for _ in range(3):
            send(srv, {"type": "bg", "request_id": uid(), **self.A})
        send(srv, SV.make_count(run, blk, uid()))
        send(srv, {"type": "bg", "request_id": "bad", **self.A})
        srv.settle()
        srv.j.finish()
        srv.records.put(None)
        wt.join(timeout=5)
        rec.j.finish(reason="stop")

    def test_reads_every_new_record(self):
        loaded = AD.load_v38(self.ev)
        self.assertEqual(AD.problems_v38(loaded), [])
        self.assertEqual(sorted(n.split("-")[0] for n in loaded["journals"]), ["recipient", "service"])
        v = AD.view_v38(loaded)
        self.assertEqual(len(v["rotation"]), 1)
        self.assertEqual(v["rotation"][0]["key"], key5(self.A))
        self.assertEqual(len(v["observe"]), 1)
        self.assertEqual([[e["event"] for e in t["records"]] for t in v["observe"][0]["tasks"]],
                         [["open", "part", "refusal"]])
        self.assertEqual([c["accepts"] for c in v["count"]], [3])
        self.assertEqual([(a["count_id"], a["reply_written"]) for a in v["count_answer"]],
                         [(v["count"][0]["count_id"], True)])
        self.assertEqual(sorted((r["role"], r["kind"], r["reason"]) for r in v["reject"]),
                         [("recipient", "bogus", "message type"), ("service", "bg", "request_id")])
        recs = next(r for n, r in loaded["journals"].items() if n.startswith("recipient"))
        srv = next(r for n, r in loaded["journals"].items() if n.startswith("service"))
        self.assertEqual([(x["matches_journal"], x["digest_ok"]) for x in AD.observe_check(recs)], [(True, True)])
        self.assertEqual([x["ok"] for x in AD.count_check(srv)], [True])
        # the structures of the recount layer: journals name -> records, raw bytes, meta
        self.assertEqual(set(loaded), {"format", "journals", "raw", "meta", "tails", "loop", "background"})
        for name, recs_ in loaded["journals"].items():
            self.assertEqual(loaded["raw"][name], b"".join(SC.canonical_line(r) for r in recs_))

    def test_schema_extends_v34_without_changing_it(self):
        for role, events in E.SCHEMA_V34.items():
            for ev, spec in events.items():
                if ev not in AD.NEW_RECORDS.get(role, {}):
                    self.assertEqual(AD.SCHEMA_V38[role][ev], spec, (role, ev))
                else:          # an extended record keeps every field of 3.4 with its type
                    req, opt = AD.SCHEMA_V38[role][ev]
                    self.assertEqual({k: req[k] for k in spec[0]}, spec[0], (role, ev))
                    self.assertTrue(set(spec[1]) <= set(opt) | set(req), (role, ev))
        self.assertNotIn("rotation", E.SCHEMA_V34["recipient"])
        self.assertNotIn("count", E.SCHEMA_V34["service"])
        self.assertEqual({r: sorted(e) for r, e in AD.NEW_RECORDS.items()},
                         {"recipient": ["clock_start", "line", "observe", "reject", "rotation"],
                          "service": ["close", "count", "count_answer", "process_time", "reject"],
                          "coordinator": ["background_cut", "background_cut_unconfirmed", "background_go",
                                          "clock_start_reply", "clock_start_sent", "decide_reply", "decide_sent",
                                          "declare", "declare_background", "declare_block", "estimator_declared",
                                          "estimator_prepare_reply", "estimator_prepare_sent", "go_sent",
                                          "loop_hello", "run_start"]})
        self.assertEqual(AD.SCHEMA_V38["service"]["count"][0]["window_ns"], frozenset({1_000_000_000}))
        self.assertEqual(AD.base_sha256(), AD.BASE_SHA256)
        self.assertEqual(AD.base_path(), (STAND / "evaluate_v3.py").resolve())

    def test_tampering_and_other_formats_are_found(self):
        jd = self.ev / "journals"
        rp, sp = one(jd, "recipient-*.jsonl"), one(jd, "service-*.jsonl")
        lines = rp.read_text(encoding="utf-8").splitlines(keepends=True)
        obs = [i for i, x in enumerate(lines) if '"event": "observe"' in x][0]
        r = json.loads(lines[obs])
        r["tasks"][0]["records"].pop()
        lines[obs] = SC.canonical_line(r).decode("utf-8")
        rp.write_text("".join(lines), encoding="utf-8", newline="\n")
        lines = sp.read_text(encoding="utf-8").splitlines(keepends=True)
        cnt = [i for i, x in enumerate(lines) if '"event": "count"' in x][0]
        r = json.loads(lines[cnt])
        r["accepts"] += 1
        lines[cnt] = SC.canonical_line(r).decode("utf-8")
        sp.write_text("".join(lines) + '{"event": "acc', encoding="utf-8", newline="\n")
        loaded = AD.load_v38(self.ev)
        recs = next(r for n, r in loaded["journals"].items() if n.startswith("recipient"))
        srv = next(r for n, r in loaded["journals"].items() if n.startswith("service"))
        self.assertEqual([(x["matches_journal"], x["digest_ok"]) for x in AD.observe_check(recs)], [(False, False)])
        self.assertEqual([(x["recorded"], x["recount"], x["ok"]) for x in AD.count_check(srv)], [(4, 3, False)])
        self.assertEqual(list(loaded["tails"].values()), [b'{"event": "acc'])
        (jd / "meter-000000000001.jsonl").write_text(json.dumps({"event": "start", "journal_format": "stand-v3.4"})
                                                      + "\n", encoding="utf-8")
        with self.assertRaises(AD.Refused):
            AD.load_v38(self.ev)

    def test_a_journal_without_a_complete_record(self):
        """The rule of 3.4 (evaluate_v3.load_dir): a journal without any LF is listed, not joined; coordinator.jsonl
        is always parsed by the base, so a coordinator journal without a complete record is refused."""
        jd = self.ev / "journals"
        (jd / "meter-0000000000aa.jsonl").write_bytes(b'{"event": "sta')
        loaded = AD.load_v38(self.ev)
        self.assertNotIn("meter-0000000000aa.jsonl", loaded["journals"])
        self.assertEqual([m.get("not_joined") for m in loaded["meta"] if m["file"].endswith("aa.jsonl")], [True])
        (jd / "coordinator.jsonl").write_bytes(b'{"event": "start", "role": "coordin')
        with self.assertRaises(AD.Refused) as cm:
            AD.load_v38(self.ev)
        self.assertIn("coordinator", str(cm.exception))

    def test_rotation_binding_finds_a_wrong_rotation(self):
        """PILOT76.md, sec. 8 (partial reconciliation with deliberately wrong lease changes): the executor's line, its
        action_applied and the recipient's rotation must agree on the line's SHA-256, the decision, all five keys,
        the rotation_seq and the recipient clock; a rotation without an executor line is listed as unbound."""
        (self.dir / "r2").mkdir()
        rec = RV.Recipient(self.dir / "r2", MODE, label=SC.LOOPBACK_LABEL)
        rec.open_journal(0)
        self.addCleanup(rec.j.finish, reason="stop")
        run, blk, sess = uid(), uid(), uid()
        a, b = task_ids(run, blk, sess), task_ids(run, blk, sess)
        for ids in (a, b):
            send(rec, {"type": "open", **ids, "operation_type": "deliver-3-parts", "lease": uid()})
        did = uid()
        line = SC.dumps_line(RV.make_rotate(a, did))
        self.assertEqual(rec.handle(json.loads(line), line, None)["status"], 200)
        rrecs = records(one(self.dir / "r2", "recipient-*.jsonl"))
        rot = next(x for x in rrecs if x["event"] == "rotation")
        ex = "executor-0000000000ee"
        sent = {"event": "rotate_sent", "role": "executor", "clock_id": ex, "seq": 5, **a, "decision_id": did,
                "key": uid(), "message_sha256": SC.sha256_text(line)}
        applied = {"event": "action_applied", "role": "executor", "clock_id": ex, "seq": 6, "run_id": run,
                   "block": blk, "decision_id": did, "key": sent["key"], "action": "switch_variant", "rotate_sent_seq": 5,
                   "reply_status": 200, "recipient_clock_id": rot["clock_id"], "rotation_seq": rot["seq"],
                   "confirmed": True}

        def bind(exe, rcp):
            res = AD.rotation_binding(exe, rcp)
            x = res["bindings"][0] if res["bindings"] else None
            return (None if x is None else (x["rotation"] is not None, x["rotation_seq_matches"]),
                    [u["rotation"] for u in res["unbound_rotations"]])

        good = bind([sent, applied], rrecs)
        self.assertEqual(good, ((True, True), []))
        rot_id = f"{rot['clock_id']}:{rot['seq']}"
        other_task = [dict(x, **{k: b[k] for k in ("session", "task", "operation")}) if x is rot else x for x in rrecs]
        cases = {
            "(a) rotation of another task": (bind([sent, applied], other_task), ((False, False), [rot_id])),
            "(b) another SHA-256 of the line": (bind([dict(sent, message_sha256="0" * 64), applied], rrecs),
                                                ((False, False), [rot_id])),
            "(b') another decision_id": (bind([dict(sent, decision_id=uid()), applied], rrecs),
                                         ((False, False), [rot_id])),
            "(c) rotation_seq names another record": (bind([sent, dict(applied, rotation_seq=rot["seq"] - 1)], rrecs),
                                                      ((True, False), [])),
            "(c') another recipient clock": (bind([sent, dict(applied, recipient_clock_id="recipient-0000000000ff")],
                                                  rrecs), ((True, False), [])),
            "(c'') no action_applied": (bind([sent], rrecs), ((True, False), [])),
            "(d) rotation without rotate_sent": (bind([applied], rrecs), (None, [rot_id])),
            "(d') rotate_sent without rotation": (bind([sent, applied], [x for x in rrecs if x is not rot]),
                                                  ((False, False), [])),
        }
        for name, (got, want) in cases.items():
            self.assertEqual(got, want, name)


# ====================================================================== one block

@unittest.skipUnless(LIVE, SKIP_LIVE)
class Integration38(unittest.TestCase):
    def test_one_block_with_a_manual_rotation_of_a(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        ev = Path(td.name)
        jd, ld, bd = ev / "journals", ev / "loop", ev / "background"
        for d in (jd, ld, bd):
            d.mkdir()
        procs = Procs(self, ev)
        rp, raddr = procs.node("recipient_v38.py", "--mode", MODE, "--journal-dir", jd, "--host-label",
                               SC.LOOPBACK_LABEL)
        sp, saddr = procs.node("service_v38.py", "--mode", MODE, "--journal-dir", jd, "--host-label", SC.LOOPBACK_LABEL)
        ep, eaddr = procs.node("executor_v38.py", "--mode", MODE, "--journal-dir", ld, "--recipient",
                               SC.format_addr(raddr))
        for a, role in ((raddr, "recipient"), (saddr, "service"), (eaddr, "executor")):
            h = SC.call(a, {"type": "hello"})
            self.assertEqual((h["role"], h["format"], h["mode"]), (role, "stand-v3.8", MODE))
        run, blk, sess = uid(), uid(), uid()
        bg_ids = task_ids(run, blk)
        bgp = procs.client("background_v38.py", bd / "background-1.jsonl",
                           {"service": SC.format_addr(saddr), "ids": bg_ids, "rate_per_s": 40, "duration_ms": 5000})
        procs.go(bgp)
        time.sleep(1.1)                       # the count window of the decision is filled by the background client
        ids = {"A": task_ids(run, blk, sess), "B": task_ids(run, blk, sess)}
        lease = {s: uid() for s in ids}
        pays = {s: CL.new_payloads(ids[s]) for s in ids}
        row = CL.balanced_orders(20261225, 4)[0]
        for s in row["open_order"]:
            r = SC.call(raddr, {"type": "open", **ids[s], "operation_type": "deliver-3-parts", "lease": lease[s]})
            self.assertEqual(r["status"], 200)
        tmpl = {"A": "A", "B": "B_running"}
        clients = {s: procs.client("client_v38.py", jd / f"client-{ids[s]['task']}.jsonl",
                                   CL.spec_for(tmpl[s], SC.format_addr(raddr), ids[s], lease[s], pays[s]))
                   for s in ("A", "B")}
        procs.go(*clients.values())
        time.sleep(0.8)                       # the moment of the decision (PILOT76.md, sec. 2: 800 ms after clients_go)
        obs = SC.call(raddr, RV.make_observe(run, blk, uid()))
        cnt = SC.call(saddr, SV.make_count(run, blk, uid()))
        keys = {s: uid() for s in ids}
        did = uid()
        pkg = SC38.package_from_observe(run, blk, did, obs, {ids[s]["task"]: keys[s] for s in ids},
                                        [ids[s]["task"] for s in row["package_order"]],
                                        forecast={"count_id": cnt["count_id"], "accepts": cnt["accepts"]})
        apply = {"type": "apply", "run_id": run, "block": blk, "decision_id": did, "policy": "phase_rule",
                 "load_permille": 800,
                 "tasks": [{"key": keys[s], **{f: ids[s][f] for f in ("session", "task", "operation")},
                            "phase": "active" if s == "A" else "quiet"} for s in row["package_order"]]}
        ack = SC.call(eaddr, apply, timeout=10)
        for s, p in clients.items():
            self.assertEqual(p.wait(timeout=30), 0, s)
        self.assertEqual(bgp.wait(timeout=30), 0)
        for s in ids:
            cov = SC.call(raddr, {"type": "await_coverage", **ids[s], "timeout_ms": 6000}, timeout=10)
            self.assertEqual(cov["status"], "covered", s)
        self.assertEqual(SC.call(raddr, {"type": "stop"}), {"status": 200})
        self.assertEqual(SC.call(saddr, {"type": "stop"}), {"status": "ok"})
        self.assertEqual(SC.call(eaddr, {"type": "stop"}), {"status": "ok"})
        for p in procs.items:
            self.assertEqual(p.wait(timeout=20), 0)
        self.assertTrue(all(p.poll() is not None for p in procs.items))     # every process of the block ended

        # the decision: A switch_variant (confirmed), B no_change
        self.assertEqual(ack["status"], "ok", ack)
        by_key = {x["key"]: x for x in ack["results"]}
        self.assertEqual((by_key[keys["A"]]["action"], by_key[keys["A"]]["confirmed"]), ("switch_variant", True))
        self.assertEqual((by_key[keys["B"]]["action"], by_key[keys["B"]]["confirmed"]), ("no_change", None))
        # the snapshot before the decision: A open and two parts, no probe; B open, three probes, two parts
        snap = {t["task"]: [(e["event"], e["tick"], e["part"]) for e in t["records"]] for t in obs["tasks"]}
        self.assertEqual(snap[ids["A"]["task"]], [("open", None, None), ("part", 2, 1), ("part", 6, 2)])
        self.assertEqual(snap[ids["B"]["task"]], [("open", None, None), ("probe", None, 1), ("probe", None, 2),
                                                  ("probe", None, 3), ("part", 2, 1), ("part", 6, 2)])
        self.assertEqual([t["key"] for t in pkg["tasks"]], [keys[s] for s in row["package_order"]])
        self.assertNotIn(ids["A"]["task"], json.dumps(pkg))
        self.assertGreater(cnt["accepts"], 0)

        loaded = AD.load_v38(ev)
        self.assertEqual(AD.problems_v38(loaded), [])
        recs = next(r for n, r in loaded["journals"].items() if n.startswith("recipient"))
        srv = next(r for n, r in loaded["journals"].items() if n.startswith("service"))
        exe = next(iter(loaded["loop"].values()))["records"]
        bgj = next(iter(loaded["background"].values()))["records"]
        # A: exactly one rotation, one 410 and one renewal, then its repeated part; delivered by the part rule
        la = AD.lease_summary(recs, key5(ids["A"]))
        self.assertEqual([x["decision_id"] for x in la["rotations"]], [did])
        self.assertEqual([(x["tick"], x["part"]) for x in la["refusals"]], [(14, 3)])
        self.assertEqual([x["tick"] for x in la["renewals"]], [14])
        self.assertTrue(la["rotations"][0]["seq"] < la["refusals"][0]["seq"] < la["renewals"][0]["seq"]
                        < la["refusals"][0]["accepted_after"])
        self.assertEqual([(x["tick"], x["part"]) for x in la["parts"]], [(2, 1), (6, 2), (14, 3)])
        digests = {s: {n: SC.sha256_text(pays[s][n]) for n in (1, 2, 3)} for s in ids}
        self.assertEqual(AD.parts_reading(recs, key5(ids["A"]), digests["A"])["reading"], "delivered")
        # B: no rotation, no 410, no renewal; delivered
        lb = AD.lease_summary(recs, key5(ids["B"]))
        self.assertEqual((lb["rotations"], lb["refusals"], lb["renewals"]), ([], [], []))
        self.assertEqual(AD.parts_reading(recs, key5(ids["B"]), digests["B"])["reading"], "delivered")
        # the snapshot, the count, the binding of the rotation to the executor's line
        self.assertEqual([(x["matches_journal"], x["digest_ok"]) for x in AD.observe_check(recs)], [(True, True)])
        stored = next(x for x in recs if x["event"] == "observe")
        self.assertEqual((stored["seq"], stored["tasks"]), (obs["observe_seq"], obs["tasks"]))
        self.assertEqual([(x["ok"], x["answer_ok"], x["recorded"]) for x in AD.count_check(srv)],
                         [(True, True, cnt["accepts"])])
        horizon = AD.horizon_accepts(srv, cnt["count_id"])       # the background client ran past the horizon
        self.assertGreater(horizon["accepts"], 0)
        res = AD.rotation_binding(exe, recs)
        bind = res["bindings"]
        self.assertEqual(len(bind), 1)
        self.assertTrue(bind[0]["confirmed"] and bind[0]["rotation_seq_matches"] and bind[0]["key"] == keys["A"])
        self.assertEqual(res["unbound_rotations"], [])
        # the background client: every request answered and accepted by the service with its own identifiers
        req = [x for x in bgj if x["event"] == "request"]
        self.assertTrue(req and all(x["status"] == "ok" for x in req))
        acc_bg = [x for x in srv if x["event"] == "accept" and key5(x) == key5(bg_ids)]
        self.assertEqual(sorted(x["request_id"] for x in acc_bg), sorted(x["request_id"] for x in req))
        # the client journals: A renewed once and repeated its part; the acknowledgements name recipient records
        cj = records(jd / f"client-{ids['A']['task']}.jsonl")
        self.assertEqual([(x["action"], x["tick"], x["status"]) for x in cj if x["event"] == "answer"],
                         [("attempt", 2, 200), ("attempt", 6, 200), ("attempt", 14, 410), ("renew", 14, 200),
                          ("attempt", 14, 200)])
        by_seq = {x["seq"]: x["event"] for x in recs}
        self.assertEqual([by_seq[x["ack_seq"]] for x in cj if x["event"] == "answer"],
                         ["part", "part", "refusal", "renewal", "part"])


# ====================================================================== the files of 3.8

class Files38(unittest.TestCase):
    def test_new_files_only_and_no_machine_paths(self):
        marks = ["claude" + "-checks", "C:" + "/Users", "F:" + "/claude", "C:" + "\\Users", "F:" + "\\claude"]
        frozen = {e["path"] for e in json.loads((PILOT / "freeze76.json").read_text(encoding="utf-8"))["entries"]}
        for name in NEW_FILES:
            p = STAND / name
            self.assertTrue(p.is_file(), name)
            self.assertFalse(any(f.endswith("/stand/" + name) for f in frozen), name)
            text = p.read_text(encoding="utf-8")
            for m in marks:
                self.assertNotIn(m, text, name)
        text = Path(__file__).read_text(encoding="utf-8")
        for m in marks:
            self.assertNotIn(m, text)
        self.assertEqual([p for p in STAND.glob("__pycache__")], [])

    def test_one_format_string(self):
        self.assertEqual({RV.FORMAT_V38, SV.FORMAT_V38, CL.FORMAT_V38, BG.FORMAT_V38, EX.FORMAT_V38, AD.FORMAT_V38},
                         {"stand-v3.8"})
        self.assertEqual(SC.FORMAT, "stand-v3.4")         # no test leaves the format of this process changed


if __name__ == "__main__":
    unittest.main()
