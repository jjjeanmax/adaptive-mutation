"""stand/ version 3.6 (Codex message 69, item 2): two harmless tasks of one session in one block, with overlapping
intervals and separate completion, on one computer.

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_stand_controls_v36 -v

Base36 checks the base module of evaluate_v36 (pinned SHA-256, counted substitutions; the 17 stored evaluation.json of
versions 3.1-3.4 reproduced byte for byte by evaluate_v3 and by the base module of 3.6, the one of version 3.5 by
evaluate_v35; the identifier rule of 3.6 inactive for 3.1-3.5).  Wire36 checks adapter_v36 (shared session accepted;
repeated task, operation, request_id, (session, task) pair, lease or a session equal to another identifier refused;
adapter_v3 unchanged).  StandV36Synthetic builds invented stand-v3.6 journals (the build34 block of the version-3.4
tests with a shared session; no processes): identifier counts, session layout, cross-task binding errors, the lost
confirmation of one task, the late message of the neighbouring task, the time tolerance.  CopiesV36 changes copies of
the records of the stored run in memory.  StoredV36 re-evaluates stand/controls_v36_run/controls-3500 and compares
with the stored files byte for byte (and keeps the fact found by the review: both deadline_covered records of every
block on one covering heartbeat).  StoredV36Staggered does the same for the second stored run
stand/controls_v36_run/staggered-3500 (staggered opens: partial overlap, deadlines on different heartbeats).
StandV36Synthetic also covers the cross-field identifier rule of the recount (a session equal to another identifier
of the run is refused) and the interval kinds of recipient_clock_checks.  CoordinatorStaggered checks the refusal of
unsupported faults with staggered opens.  ProcessesV36 starts the version-3.4 nodes through as_v36.py on 127.0.0.1
only (the meter's wire check) and runs two blocks of run_controls_v36.py and two staggered blocks; it is skipped with
a message when 127.0.0.1 cannot be bound, and a skip is not a pass.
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

import adapter_v3 as AD  # noqa: E402
import adapter_v36 as AD36  # noqa: E402
import evaluate_v3 as E  # noqa: E402
import evaluate_v35 as V35  # noqa: E402
import evaluate_v36 as V  # noqa: E402
import run_controls_v36 as RC36  # noqa: E402
import stand_common_v3 as SC  # noqa: E402
import test_stand_controls_v3 as T  # noqa: E402
import test_stand_controls_v35 as T35  # noqa: E402

MS = 1_000_000
RUN, BLK = T.RUN, T.BLK
RUN_DIR = STAND / "controls_v36_run" / "controls-3500"
LATE_B = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 31, 3100 * MS))
BOTH_B = ((1, 3, 300 * MS), (2, 4, 400 * MS), (3, 5, 500 * MS))


def build36(layout="shared", share=None, reference=None, declared_layout=None, drop_cover=(), **kw):
    """One block (build34 of the version-3.4 tests) as stand-v3.6 journals.  layout 'shared': the additional task
    shares the session of the regular task (share: other identifiers to share as well); declared_layout: the value
    written in declare_block (default: layout); drop_cover: sides whose coverage_confirmed is removed.
    Returns (journals, ids)."""
    share = share if share is not None else (("session",) if layout == "shared" else ())
    if share:
        j, ids = T35.build34_shared(share, **kw)
    else:
        j = T.build34(**kw)
        ids = copy.deepcopy(T.IDS)
    for recs in j.values():
        recs[0]["journal_format"] = V.FORMAT_V36
    co = j["coordinator.jsonl"]
    co.pop()                          # run_end
    co.pop()                          # seal
    for side in drop_cover:
        co[:] = [r for r in co if not (r["event"] == "coverage_confirmed" and r["task"] == ids[side]["task"])]
    for r in co:
        if r["event"] == "run_start":
            r.update(expectations_file="expected.json", expectations_sha256="c" * 64)
        if r["event"] == "declare_block":
            r.update(session_layout=declared_layout or layout, reference_control=reference)
    co.append({"event": "run_end", "role": "coordinator", "clock_id": "coordinator-c", "seq": 0, "perf_ns": 0,
               "mono_ns": 0, "wall_utc_ns": 0, "mode": T.MODE, "run_id": RUN, "completed": True})
    T35.renumber_coordinator(co)
    T.seal_coordinator(co)
    return j, ids


def ev36(j):
    return V.evaluate_journals_v36(j)


def state(res, label):
    return next(t["state"] for t in res["v36"]["tasks"] if t["label"] == label)


def fkinds(res):
    return sorted({f["kind"] for f in res["v36"]["failures"]})


def block_msg(tasks, run_id=None, block=None):
    return AD.make_block(run_id or RUN, block or BLK, [{**t, "operation_type": T.OPTYPE} for t in tasks], 3500)


def tasks_of(share=()):
    out = []
    for s in ("regular", "additional"):
        t = {**{k: T.IDS[s][k] for k in ("session", "task", "operation")}, "request_ids": list(T.RQ[s])}
        out.append(t)
    for f in share:
        out[1][f] = out[0][f]
    return out


class Base36(unittest.TestCase):
    def test_pinned_source_and_counted_substitutions(self):
        self.assertEqual(hashlib.sha256((STAND / "evaluate_v3.py").read_bytes()).hexdigest(), V.BASE_SHA256)
        self.assertEqual([c for _, _, c in V.SUBSTITUTIONS], [8, 1, 1])
        self.assertEqual(V.M.FORMATS[-1], "stand-v3.6")
        self.assertNotIn("stand-v3.5", V.M.FORMATS)
        self.assertEqual(E.FORMATS, ("stand-v3.1", "stand-v3.2", "stand-v3.3", "stand-v3.4"))
        self.assertEqual(V35.M.FORMATS[-1], "stand-v3.5")
        self.assertNotIn("stand-v3.6", V35.M.FORMATS)
        self.assertIsNot(V.M, E)
        self.assertIsNot(V.M, V35.M)

    def test_other_source_or_count_refused(self):
        with mock.patch.object(V, "BASE_SHA256", "0" * 64):
            with self.assertRaises(V.Refused):
                V.load_base()
        with mock.patch.object(V, "SUBSTITUTIONS", (('== "stand-v3.4"', " in _V34_FAMILY", 7),)):
            with self.assertRaises(V.Refused):
                V.load_base()

    def test_stored_evaluations_of_3x_reproduced(self):
        """The 17 stored evaluation.json of versions 3.1-3.4 byte for byte by evaluate_v3 and by the base module of
        3.6; the one of version 3.5 by evaluate_v35."""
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
        d35 = STAND / "controls_run_v35" / "controls-3500"
        self.assertEqual(V35.M.dumps(V35.evaluate_dir(d35)).encode("utf-8"), (d35 / "evaluation.json").read_bytes())

    def test_identifier_rule_of_36_inactive_for_earlier_formats(self):
        used = V.Counter({("session", "s"): 2})
        for fmt in ("stand-v3.3", "stand-v3.4", "stand-v3.5"):
            self.assertIs(V._v36_identifier_use(used, {}, fmt), used)
        j, _ = T35.build34_shared(("session",))
        for mod in (E, V.M):
            with self.subTest(module=mod.__name__):
                with self.assertRaisesRegex(mod.JoinError, r"session '[0-9a-f]{32}' is not unique in the run"):
                    mod.evaluate_journals(copy.deepcopy(j))

    def test_schema_v36_extends_v34_only_for_the_coordinator(self):
        for role in ("recipient", "meter", "service", "client"):
            self.assertEqual(V.M.SCHEMA_V36[role], V.M.SCHEMA_V34[role])
        self.assertEqual(set(V.M.SCHEMA_V36["coordinator"]), set(V.M.SCHEMA_V34["coordinator"]))
        changed = {e for e in V.M.SCHEMA_V36["coordinator"]
                   if V.M.SCHEMA_V36["coordinator"][e] != V.M.SCHEMA_V34["coordinator"][e]}
        self.assertEqual(changed, {"run_start", "declare_block", "fault_injected"})


class Wire36(unittest.TestCase):
    def test_shared_session_accepted_by_36_refused_by_34(self):
        msg = block_msg(tasks_of(("session",)))
        self.assertIsNone(AD36.check_block(msg, 3500))
        self.assertEqual(AD.check_block(msg, 3500), "identifier repeated")         # version 3.4 unchanged
        self.assertIsNone(AD36.check_block(block_msg(tasks_of()), 3500))

    def test_repeats_other_than_the_session_refused(self):
        cases = [(("session", "task"), "task repeated"), (("operation",), "operation repeated"),
                 (("session", "operation"), "operation repeated")]
        for share, why in cases:
            with self.subTest(share=share):
                self.assertEqual(AD36.check_block(block_msg(tasks_of(share)), 3500), why)
        t = tasks_of(("session",))
        t[1]["request_ids"][2] = t[0]["request_ids"][0]
        self.assertEqual(AD36.check_block(block_msg(t), 3500), "request_id repeated")
        t = tasks_of()
        t[1]["session"] = t[0]["task"]                       # a session equal to another identifier of the block
        self.assertEqual(AD36.check_block(block_msg(t), 3500), "identifier repeated")
        t = tasks_of()
        t[1]["session"] = RUN
        self.assertEqual(AD36.check_block(block_msg(t), 3500), "identifier repeated")
        t = tasks_of(("session",))
        t[1]["session"] = "not-hex"
        self.assertEqual(AD36.check_block(block_msg(t), 3500), "identifier is not 32 lowercase hex")
        self.assertEqual(AD36.check_block(block_msg(t), 3300), "duration_ms differs from the mode window 3300")

    def test_exchange_with_leases(self):
        t = tasks_of(("session",))
        blk = block_msg(t)
        ids = [{"run_id": RUN, "block": BLK, **{k: x[k] for k in ("session", "task", "operation")}} for x in t]
        opens = [AD.make_open(ids[0], T.OPTYPE, T.LEASE["regular"]), AD.make_open(ids[1], T.OPTYPE, T.LEASE["additional"])]
        self.assertIsNone(AD36.check_exchange(blk, opens, 3500, T.OPTYPE))
        self.assertEqual(AD.check_exchange(blk, opens, 3500, T.OPTYPE), "identifier repeated")
        same = [opens[0], AD.make_open(ids[1], T.OPTYPE, T.LEASE["regular"])]
        self.assertEqual(AD36.check_exchange(blk, same, 3500, T.OPTYPE), "identifier repeated")
        self.assertEqual(AD36.check_exchange(blk, [opens[0], opens[0]], 3500, T.OPTYPE),
                         "open does not match a declared task")

    def test_install_only_replaces_in_memory(self):
        orig_b, orig_x = AD.check_block, AD.check_exchange
        with mock.patch.object(AD, "check_block", orig_b), mock.patch.object(AD, "check_exchange", orig_x):
            AD36.install()
            self.assertIs(AD.check_block, AD36.check_block)
            self.assertIsNone(AD.check_block(block_msg(tasks_of(("session",))), 3500))
        self.assertIs(AD.check_block, orig_b)
        self.assertIs(AD36.check_block._v34, orig_b)
        self.assertIn(b'return "identifier repeated"', (STAND / "adapter_v3.py").read_bytes())


class StandV36Synthetic(unittest.TestCase):
    def test_shared_session_accepted_and_states_kept_apart(self):
        res = ev36(build36()[0])
        self.assertTrue(res["integrity_v36"]["accepted"], res["v36"]["failures"])
        self.assertEqual(res["journal_format"], "stand-v3.6")
        self.assertEqual(res["v36"]["identifiers"]["blocks_with_a_shared_session"], 1)
        a, b = state(res, "A"), state(res, "B")
        self.assertEqual((a["outcome"], a["goal"], a["reconciliation"]), ("delivered", "delivered", "complete"))
        self.assertEqual((b["outcome"], b["goal"], b["reconciliation"]),
                         ("not_delivered", "not_delivered_confirmed", "complete"))
        rc = res["v36"]["blocks"][0]["recipient_clock"]
        self.assertTrue(rc["overlap"])

    def test_the_state_of_each_task_equals_its_state_with_separate_sessions(self):
        """The same invented block with a shared session and with a session of its own for each task: every field
        of both tasks is identical (times included, they are the same invented readings)."""
        sh, sep = ev36(build36()[0]), ev36(build36(layout="separate")[0])
        for label in ("A", "B"):
            c = V.compare_states(state(sh, label), state(sep, label))
            self.assertEqual((c["identical"], c["of"], c["differing"]), (15, 15, []), label)

    def test_identifier_counts(self):
        k = lambda b, s, t, o: (RUN, b, s, t, o)
        fmt = V.FORMAT_V36
        used = V.Counter({("session", "s1"): 2, ("task", "t1"): 1, ("task", "t2"): 1})
        self.assertEqual(V._v36_identifier_use(used, {k("b1", "s1", "t1", "o1"): 0, k("b1", "s1", "t2", "o2"): 0},
                                               fmt)[("session", "s1")], 1)
        # a session in two blocks
        self.assertEqual(V._v36_identifier_use(used, {k("b1", "s1", "t1", "o1"): 0, k("b2", "s1", "t2", "o2"): 0},
                                               fmt)[("session", "s1")], 2)
        # a repeated (session, task) pair: the task keeps its count 2 as well
        used = V.Counter({("session", "s1"): 2, ("task", "t1"): 2})
        out = V._v36_identifier_use(used, {k("b1", "s1", "t1", "o1"): 0, k("b1", "s1", "t1", "o2"): 0}, fmt)
        self.assertEqual((out[("session", "s1")], out[("task", "t1")]), (2, 2))
        used = V.Counter({("operation", "o1"): 2, ("request_id", "r1"): 2})
        self.assertEqual(dict(V._v36_identifier_use(used, {}, fmt)), dict(used))

    def test_repeated_task_and_operation_refused(self):
        for share, pattern in ((("operation",), r"operation '[0-9a-f]{32}' is not unique in the run"),
                               (("session", "operation"), r"operation '[0-9a-f]{32}' is not unique in the run")):
            with self.subTest(share=share):
                j, _ = build36(share=share)
                with self.assertRaisesRegex(V.M.JoinError, pattern):
                    ev36(j)

    def test_repeated_task_refused_by_the_identifier_rule(self):
        """(session, task) shared: the digests of the second declaration are made unique first, so the refusal comes
        from the identifier counts and not from the repeated digests.  The session (its pair count) and the task
        both count 2; the base names the first of them in its own order."""
        j, ids = build36(share=("session", "task"))
        co = j["coordinator.jsonl"]
        decl = [r for r in co if r["event"] == "declare" and r["side"] == "additional"]
        self.assertEqual(len(decl), 1)
        decl[0]["parts"] = [{"part": n, "sha256": hashlib.sha256(f"unique-{n}".encode()).hexdigest()} for n in (1, 2, 3)]
        T35.reseal(co)
        with self.assertRaises(V.M.JoinError) as cm:
            ev36(j)
        self.assertRegex(str(cm.exception), r"^(session|task) '[0-9a-f]{32}' is not unique in the run$")
        self.assertNotIn("digest", str(cm.exception))
        self.assertIn(ids["regular"]["session" if str(cm.exception).startswith("session") else "task"],
                      str(cm.exception))

    def test_session_equal_to_another_identifier_refused(self):
        """Finding 2 of the review of 3.6: a session value equal to another identifier of the run is refused by the
        recount, as on the wire ('identifier repeated').  The shared session of the block is replaced everywhere by
        the operation, a planned request_id of A or the block; the coordinator journal is resealed."""
        ok = ev36(build36()[0])
        self.assertTrue(ok["integrity_v36"]["accepted"], ok["v36"]["failures"])
        for what in ("operation", "request_id", "block"):
            with self.subTest(equal_to=what):
                j, ids = build36()
                session = ids["regular"]["session"]
                value = {"operation": ids["regular"]["operation"], "request_id": T.RQ["regular"][0], "block": BLK}[what]
                j = json.loads(json.dumps(j).replace(session, value))
                T35.reseal(j["coordinator.jsonl"])
                msg = block_msg([{**t, "session": value} for t in tasks_of(("session",))])
                self.assertEqual(AD36.check_block(msg, 3500), "identifier repeated")      # the wire
                with self.assertRaisesRegex(V.M.JoinError, rf"session '{value}' is not unique in the run"):
                    ev36(j)

    def test_cross_field_counts(self):
        k = lambda b, s, t, o: (RUN, b, s, t, o)
        fmt = V.FORMAT_V36
        declared = {k("b1", "s1", "t1", "o1"): 0, k("b1", "s1", "t2", "o2"): 0}
        used = V.Counter({("session", "s1"): 2, ("task", "t1"): 1, ("task", "t2"): 1, ("operation", "o1"): 1,
                          ("operation", "o2"): 1, ("block", "b1"): 1})
        self.assertEqual(V._v36_identifier_use(used, declared, fmt)[("session", "s1")], 1)
        for value in ("o1", "t2", "b1"):
            with self.subTest(value=value):
                d2 = {(r, b, value, t, o): 0 for (r, b, s, t, o) in declared}
                u2 = V.Counter({(("session", value) if f == "session" else (f, v)): n for (f, v), n in used.items()})
                self.assertEqual(V._v36_identifier_use(u2, d2, fmt)[("session", value)], 2)
        d3 = {(r, b, RUN, t, o): 0 for (r, b, s, t, o) in declared}       # equal to the run_id
        u3 = V.Counter({(("session", RUN) if f == "session" else (f, v)): n for (f, v), n in used.items()})
        self.assertEqual(V._v36_identifier_use(u3, d3, fmt)[("session", RUN)], 2)

    def test_recipient_clock_interval_kinds(self):
        """recipient_clock_checks on invented records of one recipient clock: one covering heartbeat for both
        deadline_covered records (same_heartbeat), staggered opens (partial), the first task covered last (nested);
        the inside_neighbour_interval flags."""
        def rec(seq, mono=None, **kw):
            return {"clock_id": "recipient-r", "seq": seq, "mono_ns": (mono if mono is not None else seq) * MS, **kw}

        def run(opens, dcs, covs, thirds):
            idx, states = {}, {}
            for side, o, d, c, t in zip(V.SIDES, opens, dcs, covs, thirds):
                for r in (rec(o), rec(d, covering_seq=c), rec(t)):
                    idx[("recipient-r", r["seq"])] = r
                states[side] = {"open_event": f"recipient-r:{o}", "deadline_covered_event": f"recipient-r:{d}",
                                "_third_event": idx[("recipient-r", t)]}
            return V.recipient_clock_checks(states, idx)

        same = run((1, 2), (11, 12), (10, 10), (5, 7))
        self.assertEqual((same["overlap"], same["deadline_heartbeats_separate"], same["interval_kind"]),
                         (True, False, "same_heartbeat"))
        self.assertTrue(same["separate_completion"])            # true for any pair: not a sign of separate intervals
        self.assertEqual(same["inside_neighbour_interval"]["A"], {"deadline_covered": False, "third_part": True})
        part = run((1, 20), (31, 51), (30, 50), (5, 40))
        self.assertEqual((part["interval_kind"], part["first_opened"], part["first_deadline_covered"]),
                         ("partial", "A", "A"))
        self.assertEqual(part["inside_neighbour_interval"], {"A": {"deadline_covered": True, "third_part": False},
                                                             "B": {"deadline_covered": False, "third_part": False}})
        self.assertEqual((part["open_gap_ns"], part["deadline_covered_gap_ns"]), (19 * MS, 20 * MS))
        nest = run((1, 20), (61, 41), (60, 40), (5, 30))
        self.assertEqual(nest["interval_kind"], "nested")
        apart = run((1, 40), (31, 71), (30, 70), (5, 50))
        self.assertEqual((apart["overlap"], apart["interval_kind"]), (False, None))

    def test_session_layout_and_reference(self):
        res = ev36(build36(declared_layout="separate")[0])
        self.assertEqual(fkinds(res), ["session_layout"])
        self.assertFalse(res["integrity_v36"]["accepted"])
        self.assertTrue(res["integrity"]["accepted"])
        res = ev36(build36(reference="C9")[0])                    # itself, of layout shared
        self.assertEqual(fkinds(res), ["reference"])
        res = ev36(build36(reference="X1")[0])
        self.assertEqual(fkinds(res), ["reference"])

    def test_cross_task_binding_coverage_confirmation(self):
        """The coordinator's coverage_confirmed of A names the deadline_covered record of B (the neighbour in the
        same session): cross_task_binding naming both tasks.  The base, unchanged, also records a coverage failure
        (the run is not accepted), but the outcomes it computed from the recipient's records stay; the state of B is
        identical to the block without the error, A differs in its reconciliation and confirmation only."""
        clean = ev36(build36(add=BOTH_B)[0])
        j, ids = build36(add=BOTH_B)
        rec = next(recs for name, recs in j.items() if name.startswith("recipient"))
        dc_b = next(r for r in rec if r["event"] == "deadline_covered" and r["task"] == ids["additional"]["task"])
        co = j["coordinator.jsonl"]
        cc = next(r for r in co if r["event"] == "coverage_confirmed" and r["task"] == ids["regular"]["task"])
        cc.update(covered_seq=dc_b["seq"], covering_seq=dc_b["covering_seq"],
                  since_open_mono_ns=dc_b["since_open_mono_ns"])
        T35.reseal(co)
        res = ev36(j)
        f = [x for x in res["v36"]["failures"] if x["kind"] == "cross_task_binding"]
        self.assertEqual([(x["task"], x["names_task"]) for x in f], [(ids["regular"]["task"], ids["additional"]["task"])])
        self.assertFalse(res["integrity_v36"]["accepted"])
        self.assertIn("coverage", {x["kind"] for x in res["integrity"]["failures"]})
        self.assertEqual(state(res, "A")["reconciliation"], "incomplete")
        self.assertEqual(state(res, "A")["coordinator_confirmation"], "differs")
        self.assertEqual(V.compare_states(state(res, "B"), state(clean, "B"))["differing"], [])
        self.assertEqual(V.compare_states(state(res, "A"), state(clean, "A"))["differing"],
                         ["reconciliation", "coordinator_confirmation"])

    def test_cross_task_binding_meter_request(self):
        """A meter request record of A carries the keys of B (the request_id belongs to A)."""
        j, ids = build36()
        m = j["meter-m.jsonl"]
        r = next(x for x in m if x["event"] == "request" and x["request_id"] == T.RQ["regular"][0])
        r.update(task=ids["additional"]["task"], operation=ids["additional"]["operation"])
        try:
            res = ev36(j)
        except V.M.JoinError as exc:                      # the base may refuse first; never an outcome
            self.assertIn("request", str(exc))
            return
        f = [x for x in res["v36"]["failures"] if x["kind"] == "cross_task_binding"]
        self.assertTrue(any(x["event_id"] == f"meter-m:{r['seq']}" and x["names_task"] == ids["regular"]["task"]
                            for x in f), res["v36"]["failures"])
        self.assertFalse(res["integrity_v36"]["accepted"])

    def test_cross_task_binding_deadline_covered_open(self):
        """The recipient's deadline_covered of B names the open record of A."""
        j, ids = build36()
        rec = next(recs for name, recs in j.items() if name.startswith("recipient"))
        open_a = next(r for r in rec if r["event"] == "open" and r["task"] == ids["regular"]["task"])
        dc_b = next(r for r in rec if r["event"] == "deadline_covered" and r["task"] == ids["additional"]["task"])
        dc_b["open_seq"] = open_a["seq"]
        res = ev36(j)
        f = [x for x in res["v36"]["failures"] if x["kind"] == "cross_task_binding"]
        self.assertEqual([(x["task"], x["names_task"]) for x in f], [(ids["additional"]["task"], ids["regular"]["task"])])

    def test_lost_confirmation_of_one_task(self):
        """S3 on invented journals: A loses the coordinator's coverage_confirmed.  A: reconciliation incomplete, the
        recipient's deadline_covered kept, goal still 'delivered'; B: complete and identical to the block without
        the fault; A differs in exactly two fields."""
        full, drop = ev36(build36(add=BOTH_B)[0]), ev36(build36(add=BOTH_B, drop_cover=("regular",))[0])
        self.assertTrue(drop["integrity_v36"]["accepted"], drop["v36"]["failures"])
        a = state(drop, "A")
        self.assertEqual((a["outcome"], a["goal"], a["reconciliation"], a["deadline_covered"],
                          a["coordinator_confirmation"]), ("delivered", "delivered", "incomplete", True, None))
        self.assertEqual(V.compare_states(a, state(full, "A"))["differing"], ["reconciliation", "coordinator_confirmation"])
        self.assertEqual(V.compare_states(state(drop, "B"), state(full, "B"))["differing"], [])
        self.assertEqual(state(drop, "B")["reconciliation"], "complete")
        self.assertEqual(drop["v36"]["blocks"][0]["overlap"], "gap")

    def test_late_message_of_the_neighbour(self):
        """S2 on invented journals: the third part of B after its deadline (tick 31).  B: not delivered, confirmed;
        A identical to the block where B completes in time."""
        late, early = ev36(build36(add=LATE_B)[0]), ev36(build36(add=BOTH_B)[0])
        b = state(late, "B")
        self.assertEqual((b["outcome"], b["goal"], b["third_part_class"]), ("not_delivered", "not_delivered_confirmed",
                                                                            "late"))
        self.assertEqual(V.compare_states(state(late, "A"), state(early, "A"))["differing"], [])
        rc = late["v36"]["blocks"][0]["recipient_clock"]
        self.assertEqual((rc["first_completed"], rc["separate_completion"]), ("A", True))

    def test_time_tolerance(self):
        res = ev36(build36()[0])
        a = state(res, "A")
        for shift, equal in ((V.TIME_TOLERANCE_NS, True), (V.TIME_TOLERANCE_NS + 1, False)):
            with self.subTest(shift=shift):
                b = copy.deepcopy(a)
                b["times_since_open_ns"][-1] += shift
                c = V.compare_states(b, a)
                self.assertEqual(c["differing"], [] if equal else ["times"])
        b = copy.deepcopy(a)
        b["records"][3][2] += 1
        self.assertEqual(V.compare_states(b, a)["differing"], ["records", "times"])

    def test_other_format_refused(self):
        j, _ = build36()
        base = V.M.evaluate_journals(json.loads(json.dumps(j)))
        with self.assertRaises(V.Refused):
            V.evaluate_parts({**base, "journal_format": "stand-v3.5"}, j)


def stored_journals():
    return V.M.load_dir(RUN_DIR)[0]


class CopiesV36(unittest.TestCase):
    """Copies of the records of the stored run, changed in memory (no file is written)."""

    def test_client_answer_naming_the_neighbours_record(self):
        j = stored_journals()
        co = j["coordinator.jsonl"]
        s0 = next(r["block"] for r in co if r["event"] == "declare_block" and r["control"] == "S0")
        decl = {r["side"]: r for r in co if r["event"] == "declare" and r["block"] == s0}
        rec = next(recs for name, recs in j.items() if name.startswith("recipient-"))
        part_b = next(r for r in rec if r["event"] == "part" and r["task"] == decl["additional"]["task"])
        cl = j[f"client-{decl['regular']['task']}.jsonl"]
        ans = next(r for r in cl if r["event"] == "answer" and r["action"] == "attempt")
        ans["ack_seq"] = part_b["seq"]
        res = V.evaluate_journals_v36(j)
        f = [x for x in res["v36"]["failures"] if x["kind"] == "cross_task_binding"]
        self.assertEqual([(x["task"], x["names_task"]) for x in f], [(decl["regular"]["task"], decl["additional"]["task"])])
        self.assertFalse(res["integrity_v36"]["accepted"])

    def test_unchanged_copy_accepted(self):
        res = V.evaluate_journals_v36(stored_journals())
        self.assertTrue(res["integrity_v36"]["accepted"], res["v36"]["failures"])
        self.assertEqual(res["v36"]["comparison"]["summary"]["fields_identical"], 118)


class StoredV36(unittest.TestCase):
    def setUp(self):
        if not (RUN_DIR / "evaluation.json").is_file():
            self.fail("stored run controls_v36_run/controls-3500 is missing")

    def test_evaluation_reproduced_byte_for_byte(self):
        self.assertEqual(V.M.dumps(V.evaluate_dir(RUN_DIR)).encode("utf-8"), (RUN_DIR / "evaluation.json").read_bytes())

    def test_expectations_recomputed(self):
        ev = json.loads((RUN_DIR / "evaluation.json").read_text(encoding="utf-8"))
        exp_raw = (RUN_DIR / "expected.json").read_bytes()
        self.assertEqual(exp_raw, (STAND / "expected_v36.json").read_bytes())
        stored = json.loads((RUN_DIR / "expectations.json").read_text(encoding="utf-8"))
        self.assertEqual(stored["expected_sha256"], hashlib.sha256(exp_raw).hexdigest())
        rs = next(r for r in stored_journals()["coordinator.jsonl"] if r["event"] == "run_start")
        self.assertEqual(rs["expectations_sha256"], stored["expected_sha256"])
        exp = json.loads(exp_raw)
        checks = json.loads(json.dumps(RC36.check_expectations(ev, exp)))
        self.assertEqual(checks, stored["checks"])
        self.assertEqual(json.loads(json.dumps(RC36.secondary_comparison(ev, "R0", "A"))),
                         stored["secondary_comparison"])
        self.assertTrue(stored["all_reproduced"])
        self.assertEqual(exp["time_tolerance_ns"], V.TIME_TOLERANCE_NS)

    def test_live_wire_carried_a_shared_session(self):
        j = stored_journals()
        for name, recs in j.items():
            self.assertEqual(recs[0]["journal_format"], "stand-v3.6", name)
        meter = next(recs for name, recs in j.items() if name.startswith("meter-"))
        self.assertEqual([r for r in meter if r["event"] == "reject"], [])
        co = j["coordinator.jsonl"]
        layout = {r["block"]: r["session_layout"] for r in co if r["event"] == "declare_block"}
        opens = [r for r in meter if r["event"] == "block_open"]
        self.assertEqual(len(opens), 8)
        for r in opens:
            self.assertEqual(len({t["session"] for t in r["tasks"]}), 1 if layout[r["block"]] == "shared" else 2)
        self.assertEqual(sorted(layout.values()).count("shared"), 4)

    def test_earlier_programs_unchanged_in_this_process(self):
        self.assertEqual(E.FORMATS, ("stand-v3.1", "stand-v3.2", "stand-v3.3", "stand-v3.4"))
        self.assertEqual(SC.FORMAT, "stand-v3.4")
        self.assertIs(AD.check_block, AD36.check_block._v34)

    def test_first_run_deadlines_on_one_heartbeat(self):
        """Finding 1 of the review: in all eight blocks of the first run both deadline_covered records name one
        covering heartbeat, so separate completion is shown there for the delivery of the third part only."""
        ev = json.loads((RUN_DIR / "evaluation.json").read_text(encoding="utf-8"))
        got = {b["control"]: (b["recipient_clock"]["covering_seq"]["A"], b["recipient_clock"]["covering_seq"]["B"],
                              b["recipient_clock"]["interval_kind"], b["recipient_clock"]["separate_completion"])
               for b in ev["v36"]["blocks"]}
        self.assertEqual({c: v[:2] for c, v in got.items()},
                         {"R0": (50, 50), "S0": (115, 115), "R1": (180, 180), "S1": (245, 245), "R2": (310, 310),
                          "S2": (376, 376), "R3": (444, 444), "S3": (510, 510)})
        self.assertEqual({v[2] for v in got.values()}, {"same_heartbeat"})
        self.assertEqual({v[3] for v in got.values()}, {True})


RUN_DIR_ST = STAND / "controls_v36_run" / "staggered-3500"


class StoredV36Staggered(unittest.TestCase):
    """The second stored run (staggered opens, scenario_v36_staggered.json, expected_v36_staggered.json)."""

    def setUp(self):
        if not (RUN_DIR_ST / "evaluation.json").is_file():
            self.fail("stored run controls_v36_run/staggered-3500 is missing")
        self.ev = json.loads((RUN_DIR_ST / "evaluation.json").read_text(encoding="utf-8"))

    def test_evaluation_reproduced_byte_for_byte(self):
        self.assertEqual(V.M.dumps(V.evaluate_dir(RUN_DIR_ST)).encode("utf-8"),
                         (RUN_DIR_ST / "evaluation.json").read_bytes())

    def test_declared_files_and_expectations_recomputed(self):
        exp_raw = (RUN_DIR_ST / "expected.json").read_bytes()
        self.assertEqual(exp_raw, (STAND / "expected_v36_staggered.json").read_bytes())
        self.assertEqual((RUN_DIR_ST / "scenario.json").read_bytes(), (STAND / "scenario_v36_staggered.json").read_bytes())
        co = V.M.load_dir(RUN_DIR_ST)[0]["coordinator.jsonl"]
        rs = next(r for r in co if r["event"] == "run_start")
        stored = json.loads((RUN_DIR_ST / "expectations.json").read_text(encoding="utf-8"))
        self.assertEqual(rs["expectations_sha256"], hashlib.sha256(exp_raw).hexdigest())
        self.assertEqual(stored["expected_sha256"], rs["expectations_sha256"])
        self.assertEqual(rs["scenario_sha256"], hashlib.sha256((RUN_DIR_ST / "scenario.json").read_bytes()).hexdigest())
        exp = json.loads(exp_raw)
        self.assertEqual(json.loads(json.dumps(RC36.check_expectations(self.ev, exp))), stored["checks"])
        self.assertEqual(json.loads(json.dumps(RC36.secondary_comparison(self.ev, "R4", "B"))),
                         stored["secondary_comparison"])
        self.assertTrue(stored["all_reproduced"])
        self.assertEqual(len(stored["checks"]), 305)

    def test_staggered_intervals_and_separate_heartbeats(self):
        scen = json.loads((STAND / "scenario_v36_staggered.json").read_text(encoding="utf-8"))
        self.assertEqual({b["open_stagger_ms"] for b in scen["blocks"]}, {1200})
        for b in self.ev["v36"]["blocks"]:
            rc = b["recipient_clock"]
            with self.subTest(control=b["control"]):
                self.assertTrue(rc["overlap"])
                self.assertTrue(rc["deadline_heartbeats_separate"])
                self.assertEqual(rc["interval_kind"], "partial")
                self.assertNotEqual(rc["deadline_covered_seq"]["A"], rc["deadline_covered_seq"]["B"])
                self.assertGreaterEqual(rc["open_gap_ns"], 1_000_000_000)
                self.assertGreaterEqual(rc["deadline_covered_gap_ns"], 1_000_000_000)
                first = rc["first_opened"]
                self.assertTrue(rc["inside_neighbour_interval"][first]["deadline_covered"])

    def test_second_task_kept(self):
        """S5 (order and schedules swapped, B completes first), S6 (late part of A inside the interval of B), S7 (lost
        confirmation of A inside the interval of B): the other task equals its reference in 15/15 fields; in S7 A
        differs in exactly two fields."""
        rows = {(r["control"], r["label"]): r["differing"] for r in self.ev["v36"]["comparison"]["rows"]}
        self.assertEqual(rows, {("S4", "A"): [], ("S4", "B"): [], ("S5", "A"): [], ("S5", "B"): [], ("S6", "A"): [],
                                ("S6", "B"): [], ("S7", "A"): ["reconciliation", "coordinator_confirmation"],
                                ("S7", "B"): []})
        rc = {b["control"]: b["recipient_clock"] for b in self.ev["v36"]["blocks"]}
        self.assertEqual((rc["S5"]["first_completed"], rc["S5"]["first_opened"]), ("B", "B"))
        self.assertTrue(rc["S6"]["inside_neighbour_interval"]["A"]["third_part"])
        st = {(t["control"], t["label"]): t["state"] for t in self.ev["v36"]["tasks"]}
        self.assertEqual((st[("S6", "A")]["third_part_class"], st[("S6", "A")]["goal"]), ("late", "not_delivered_confirmed"))
        self.assertEqual((st[("S7", "A")]["reconciliation"], st[("S7", "A")]["coordinator_confirmation"],
                          st[("S7", "A")]["deadline_covered"]), ("incomplete", None, True))
        self.assertEqual((st[("S7", "B")]["reconciliation"], st[("S7", "B")]["coordinator_confirmation"]),
                         ("complete", "matches"))

    def test_live_wire_and_one_clients_go_per_block(self):
        j = V.M.load_dir(RUN_DIR_ST)[0]
        for name, recs in j.items():
            self.assertEqual(recs[0]["journal_format"], "stand-v3.6", name)
        meter = next(recs for name, recs in j.items() if name.startswith("meter-"))
        self.assertEqual([r for r in meter if r["event"] == "reject"], [])
        co = j["coordinator.jsonl"]
        self.assertEqual(len([r for r in co if r["event"] == "clients_go"]), 8)
        self.assertEqual(len([r for r in co if r["event"] == "open_sent"]), 16)


class CoordinatorStaggered(unittest.TestCase):
    def test_unsupported_fault_refused_before_any_record(self):
        co = RC36.Coordinator36.__new__(RC36.Coordinator36)
        co.scen, co.run_id, co.j = {}, RUN, mock.Mock()
        pb = {"control": "X", "block": BLK, "spec": {"open_stagger_ms": 1200, "service_delays": [{"side": "regular"}]}}
        with self.assertRaises(SystemExit):
            co.run_block_staggered(pb, None)
        co.j.write.assert_not_called()

    def test_first_expectations_unchanged_by_the_new_keys(self):
        """The new optional keys of check_expectations are absent from expected_v36.json."""
        exp = json.loads((STAND / "expected_v36.json").read_text(encoding="utf-8"))
        new = {"first_opened", "first_deadline_covered", "deadline_heartbeats_separate", "interval_kind",
               "inside_neighbour_interval", "open_gap_min_ns", "deadline_covered_gap_min_ns"}
        for control, want in exp["blocks"].items():
            self.assertFalse(new & set(want), control)


def can_bind():
    try:
        with socket.socket() as s:
            s.bind((SC.LOCAL_HOST, 0))
        return True
    except OSError:
        return False


@unittest.skipUnless(can_bind(), "127.0.0.1 cannot be bound: processes not started (a skip is not a pass)")
class ProcessesV36(unittest.TestCase):
    def _node(self, launcher, role, jdir, extra=()):
        p = subprocess.Popen(T.PY + launcher + [str(STAND / "node_v3.py"), "--role", role, "--mode", "controls-3500",
                                                "--journal-dir", str(jdir), "--host-label", SC.LOOPBACK_LABEL, *extra],
                             stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True, encoding="utf-8",
                             cwd=str(STAND))
        line = p.stdout.readline().strip()
        self.assertTrue(line.startswith("READY"), line)
        return p, (SC.LOCAL_HOST, int(line.split()[1]))

    def test_meter_wire_check(self):
        """The unchanged meter started through as_v36.py accepts a block whose two tasks share their session and
        refuses a repeated task; started directly (version 3.4) it refuses the shared session."""
        for launcher, fmt, shared_status in (([str(STAND / "as_v36.py")], "stand-v3.6", "ready"),
                                             ([], "stand-v3.4", "refused")):
            with self.subTest(fmt=fmt), tempfile.TemporaryDirectory() as td:
                sd, md = Path(td) / "s", Path(td) / "m"
                sd.mkdir()
                md.mkdir()
                procs, ma, sa = [], None, None
                try:
                    ps, sa = self._node(launcher, "service", sd)
                    procs.append(ps)
                    pm, ma = self._node(launcher, "meter", md, ["--service", SC.format_addr(sa)])
                    procs.append(pm)
                    self.assertEqual(SC.call(ma, {"type": "hello"})["format"], fmt)
                    r = SC.call_line(ma, SC.dumps_line(block_msg(tasks_of(("session", "task")), block=T.h("b-rep"))))
                    self.assertEqual((r["status"], r["error"]), ("refused", "task repeated" if fmt == "stand-v3.6"
                                                                 else "identifier repeated"))
                    r = SC.call_line(ma, SC.dumps_line(block_msg(tasks_of(("session",)), block=T.h("b-ok"))))
                    self.assertEqual(r["status"], shared_status)
                finally:
                    for addr in (ma, sa):
                        if addr is not None:
                            try:
                                SC.call(addr, {"type": "stop"}, timeout=5.0)
                            except OSError:
                                pass
                    for p in procs:
                        try:
                            p.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            p.kill()
                            p.wait(timeout=10)
                        p.stdout.close()

    def test_two_blocks_live(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "run"
            r = subprocess.run(T.PY + [str(STAND / "run_controls_v36.py"), str(out), "--only", "R3,S3"],
                               cwd=str(STAND), capture_output=True, text=True, encoding="utf-8", timeout=300)
            self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
            ev = json.loads((out / "evaluation.json").read_text(encoding="utf-8"))
            self.assertEqual(ev["journal_format"], "stand-v3.6")
            self.assertTrue(ev["integrity_v36"]["accepted"])
            rows = {(x["control"], x["label"]): x["differing"] for x in ev["v36"]["comparison"]["rows"]}
            self.assertEqual(rows, {("S3", "A"): ["reconciliation", "coordinator_confirmation"], ("S3", "B"): []})

    def test_two_staggered_blocks_live(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "run"
            r = subprocess.run(T.PY + [str(STAND / "run_controls_v36.py"), str(out), "--set", "staggered",
                                       "--only", "R7,S7"],
                               cwd=str(STAND), capture_output=True, text=True, encoding="utf-8", timeout=300)
            self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
            ev = json.loads((out / "evaluation.json").read_text(encoding="utf-8"))
            self.assertTrue(ev["integrity_v36"]["accepted"])
            for b in ev["v36"]["blocks"]:
                self.assertTrue(b["recipient_clock"]["deadline_heartbeats_separate"], b["control"])
            rows = {(x["control"], x["label"]): x["differing"] for x in ev["v36"]["comparison"]["rows"]}
            self.assertEqual(rows, {("S7", "A"): ["reconciliation", "coordinator_confirmation"], ("S7", "B"): []})


if __name__ == "__main__":
    unittest.main()
