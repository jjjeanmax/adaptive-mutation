"""stand/ version 3.7 (Codex message 70, item 2): a coverage confirmation of the coordinator that names the record of
the neighbouring task, or whose owner cannot be determined.

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_stand_controls_v37 -v

Layer37Synthetic builds invented stand-v3.6 journals with the helpers of the version-3.6 tests (build36: one block,
shared session, no processes): ownership classes, crediting only to the owner, no transfer, the neighbour kept, the
admission trace (0 under rule 3.7, found when the rule is replaced by a wrong one), each negative control finding
what it should, the refusal for keys of no declared task and the join_refused row of the preliminary recount.
BaseTaint37 keeps the property of the unchanged base found before the run (DESIGN_v37.md, sec. 9, item 1) on copies
of the records of the second stored run of 3.6.  Coordinator37Unit checks the scenario checks and the two faults of
the coordinator with a fake recipient and journal (threads, no sockets).  Stored37Binding and Stored37Undetermined
re-evaluate stand/controls_v37_run/* and compare with the stored files byte for byte.  Processes37 runs the blocks
R8 and G8 through run_controls_v37.py on 127.0.0.1 only; it is skipped with a message when 127.0.0.1 cannot be bound,
and a skip is not a pass.
Evidence kind: проверка программ на 127.0.0.1 (не опыт).
"""
import copy
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
TESTS = Path(__file__).resolve().parent
STAND = TESTS.parent / "stand"
for p in (STAND, TESTS):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import evaluate_v36 as V  # noqa: E402
import evaluate_v37 as L  # noqa: E402
import run_controls_v37 as RC37  # noqa: E402
import reference_v37 as REF  # noqa: E402
import test_stand_controls_v3 as T  # noqa: E402
import test_stand_controls_v35 as T35  # noqa: E402
import test_stand_controls_v36 as T36  # noqa: E402

MS = 1_000_000
BIND = STAND / "controls_v37_run" / "binding-3500"
UNDET = STAND / "controls_v37_run" / "undetermined-3500"
ST36 = STAND / "controls_v36_run" / "staggered-3500"


def block(**kw):
    """One invented block, shared session, A and B delivered (build36 of the 3.6 tests)."""
    return T36.build36(add=T36.BOTH_B, **kw)


def rec_journal(j):
    return next(recs for name, recs in j.items() if name.startswith("recipient"))


def dc_of(j, task):
    return next(r for r in rec_journal(j) if r["event"] == "deadline_covered" and r["task"] == task)


def cc_of(j, task):
    return next(r for r in j["coordinator.jsonl"] if r["event"] == "coverage_confirmed" and r["task"] == task)


def refer(j, owner, neighbour, after_neighbour=False, fault=True):
    """The coverage_confirmed of the owner names the deadline_covered of the neighbour (the fault of 3.7); with
    after_neighbour the owner's record is moved after the neighbour's (placement G); with fault a fault_injected record
    is put before block_start."""
    co = j["coordinator.jsonl"]
    d = dc_of(j, neighbour)
    c = cc_of(j, owner)
    c.update(recipient_clock_id=d["clock_id"], covered_seq=d["seq"], covering_seq=d["covering_seq"],
             since_open_mono_ns=d["since_open_mono_ns"])
    if after_neighbour:
        co.remove(c)
        co.insert(co.index(cc_of(j, neighbour)) + 1, c)
    if fault:
        bs = next(r for r in co if r["event"] == "block_start")
        co.insert(co.index(bs), {**{k: bs[k] for k in ("role", "clock_id", "mode")}, "event": "fault_injected",
                                 "seq": 0, "perf_ns": 0, "mono_ns": 0, "wall_utc_ns": 0, "run_id": bs["run_id"],
                                 "block": bs["block"], "kind": "coverage_reference_neighbour", "task": owner})
    T35.renumber_coordinator(co)
    T35.reseal(co)
    return c


def ev37(j):
    return L.evaluate_journals37(j)


def own(res, label):
    return next(r for r in res["ownership"] if r["task_label"] == label)


class Layer37Synthetic(unittest.TestCase):
    def test_clean_shared_block(self):
        j, ids = block()
        res = ev37(j)
        self.assertEqual(res["exit"], 0)
        self.assertEqual([r["classification"] for r in res["ownership"]], ["valid", "valid"])
        s = res["summary"]
        self.assertEqual((s["credited"], s["transfers"], s["erroneous_admissions_v37"], s["rule_1_agreement"]),
                         (2, 0, 0, [2, 2]))
        self.assertTrue(all(t["credited"] for t in res["tasks"]))
        n3 = res["admission"][0]["rules"]["N3"]
        self.assertEqual((n3["transfers"], n3["double_admissions"], n3["erroneous_tasks"]), (2, 2, ["A", "B"]))
        for rule in ("v37", "N1", "N2"):
            self.assertEqual(res["admission"][0]["rules"][rule]["erroneous_pairs"], 0, rule)
        self.assertEqual(res["recipient_keys"]["records_with_foreign_keys"], 0)

    def test_separate_sessions_no_transfer_under_n3(self):
        res = ev37(T36.build36(layout="separate", add=T36.BOTH_B)[0])
        self.assertEqual(res["admission"][0]["rules"]["N3"]["transfers"], 0)
        self.assertEqual(res["admission"][0]["rules"]["N3"]["erroneous_pairs"], 0)

    def _check_fault(self, j, clean, owner, neighbour):
        res, v36 = ev37(j), V.evaluate_journals_v36(copy.deepcopy(j))
        o, n = own(res, owner), own(res, neighbour)
        self.assertEqual((o["classification"], o["owner_label_by_keys"], o["owner_label_by_reference"]),
                         ("cross_task", owner, neighbour))
        self.assertEqual((o["credited_to"], o["credit_reason"]), (None, "cross_task"))
        self.assertEqual((n["classification"], n["credited_label"]), ("valid", neighbour))
        s = res["summary"]
        self.assertEqual((s["credited"], s["transfers"], s["erroneous_admissions_v37"]), (1, 0, 0))
        self.assertEqual(res["exit"], 0)
        tasks = {t["label"]: t for t in res["tasks"]}
        self.assertEqual((tasks[owner]["credited"], tasks[neighbour]["credited"]), (False, True))
        self.assertEqual(tasks[neighbour]["credited_event"], n["event_id"])
        self.assertTrue(all(t["agrees_with_rule_1"] for t in res["tasks"]))
        # the neighbour is kept: its 15 fields of 3.6 as without the error; the owner differs in two fields
        sn = next(t["state"] for t in clean["v36"]["tasks"] if t["label"] == neighbour)
        so = next(t["state"] for t in clean["v36"]["tasks"] if t["label"] == owner)
        self.assertEqual(V.compare_states(T36.state(v36, neighbour), sn)["differing"], [])
        self.assertEqual(V.compare_states(T36.state(v36, owner), so)["differing"],
                         ["reconciliation", "coordinator_confirmation"])
        tr = res["admission"][0]["rules"]
        self.assertEqual(tr["v37"]["tasks"][owner]["admitted_at_block_end"], [])
        self.assertEqual(tr["v37"]["tasks"][neighbour]["admitted_at_block_end"], [n["event_id"]])
        # N1: the owner admits the faulty record from its moment to block_end
        self.assertEqual(tr["N1"]["erroneous_tasks"], [owner])
        self.assertEqual(tr["N1"]["tasks"][owner]["first_erroneous_moment"], o["event_id"])
        self.assertTrue(tr["N1"]["tasks"][owner]["erroneous_until_block_end"])
        self.assertEqual(tr["N1"]["transfers"], 0)
        # N2: the neighbour admits the faulty record too (transfer), the owner admits nothing
        self.assertEqual((tr["N2"]["erroneous_tasks"], tr["N2"]["transfers"]), ([neighbour], 1))
        self.assertEqual(tr["N2"]["tasks"][owner]["admitted_at_block_end"], [])
        self.assertEqual(tr["N3"]["transfers"], 2)
        f = res["faults"][0]
        self.assertEqual((f["kind"], f["task_label"], f["before_block_start"], f["classification"], f["named_label"]),
                         ("coverage_reference_neighbour", owner, True, "cross_task", neighbour))
        self.assertTrue(f["follows_neighbour_record"])
        return o

    def test_reference_neighbour_owner_completes_second(self):
        """Placement F on invented journals: B (owner) names the deadline_covered of A."""
        clean = V.evaluate_journals_v36(block()[0])
        j, ids = block()
        refer(j, ids["additional"]["task"], ids["regular"]["task"])
        res = ev37(j)
        self._check_fault(j, clean, "B", "A")
        self.assertEqual([x["kind"] for x in res["evaluate_v36"]["v36_failures"]], ["cross_task_binding"])
        self.assertIn("coverage", {x["kind"] for x in res["evaluate_v36"]["base_failures"]})

    def test_reference_neighbour_owner_completes_first(self):
        """Placement G on invented journals: A (owner) names the deadline_covered of B, after B's record."""
        clean = V.evaluate_journals_v36(block()[0])
        j, ids = block()
        refer(j, ids["regular"]["task"], ids["additional"]["task"], after_neighbour=True)
        self._check_fault(j, clean, "A", "B")

    def test_other_classes_never_credited(self):
        cases = {"reference_missing": lambda c, j, ids: c.update(covered_seq=9999),
                 "reference_not_task_record": lambda c, j, ids: c.update(covered_seq=next(
                     r["seq"] for r in rec_journal(j) if r["event"] == "open" and r["task"] == ids["regular"]["task"])),
                 "fields_differ": lambda c, j, ids: c.update(since_open_mono_ns=c["since_open_mono_ns"] + 1)}
        for cls, change in cases.items():
            with self.subTest(cls=cls):
                j, ids = block()
                c = cc_of(j, ids["regular"]["task"])
                change(c, j, ids)
                T35.reseal(j["coordinator.jsonl"])
                res = ev37(j)
                self.assertEqual(own(res, "A")["classification"], cls)
                self.assertEqual((own(res, "A")["credited_to"], own(res, "B")["credited_label"]), (None, "B"))
                self.assertEqual((res["summary"]["transfers"], res["exit"]), (0, 0))

    def test_invalid_recipient_clock_not_credited(self):
        j, ids = block()
        with mock.patch.object(L, "valid_clocks", lambda ev: {ids["regular"]["task"]: False,
                                                              ids["additional"]["task"]: True}):
            res = ev37(j)
        self.assertEqual((own(res, "A")["credited_to"], own(res, "A")["credit_reason"]),
                         (None, "recipient_clock_not_valid"))
        self.assertEqual(res["summary"]["erroneous_admissions_v37"], 0)

    def test_wrong_rule_is_found_by_the_trace(self):
        """The judge of the trace does not trust the rule: a rule that credits a cross_task record to its owner gives
        erroneous admission and exit 3."""
        j, ids = block()
        refer(j, ids["additional"]["task"], ids["regular"]["task"])

        def wrong(view, rows, clocks, refused):
            return {r["event_id"]: (r["owner_by_keys"], "wrong") for r in rows}
        with mock.patch.object(L, "credit", wrong):
            res = ev37(j)
        self.assertEqual(res["exit"], 3)
        tr = res["admission"][0]["rules"]["v37"]
        self.assertEqual(tr["erroneous_tasks"], ["B"])
        self.assertTrue(tr["tasks"]["B"]["erroneous_until_block_end"])

    def test_admission_moment_and_time_in_force(self):
        j, ids = block()
        res = ev37(j)
        co = {L.eid(r): r for r in j["coordinator.jsonl"]}
        cr = res["admission"][0]["credited"]
        bs = next(r for r in j["coordinator.jsonl"] if r["event"] == "block_start")
        be = next(r for r in j["coordinator.jsonl"] if r["event"] == "block_end")
        for lab in ("A", "B"):
            c = co[cr[lab]["event_id"]]
            self.assertEqual(cr[lab]["admitting_moment"], cr[lab]["event_id"])        # its own moment
            self.assertEqual(cr[lab]["admission_since_block_start_ns"], c["perf_ns"] - bs["perf_ns"])
            self.assertEqual(cr[lab]["time_in_force_ns"], be["perf_ns"] - c["perf_ns"])

    def test_owner_undetermined_refused_and_nothing_credited(self):
        j, ids = block()
        c = cc_of(j, ids["regular"]["task"])
        c["operation"] = ids["additional"]["operation"]
        T35.reseal(j["coordinator.jsonl"])
        res = ev37(j)
        self.assertEqual(res["exit"], 2)
        self.assertTrue(res["summary"]["refused"])
        self.assertEqual(res["summary"]["credited"], 0)
        self.assertIsNone(res["admission"])
        text = res["evaluate_v36"]["refusal"]["text"]
        self.assertEqual(text, f"coverage_confirmed {L.eid(c)} names an undeclared task")
        self.assertEqual((own(res, "A")["classification"], own(res, "A")["owner_by_keys"]), ("owner_undetermined", None))
        self.assertEqual(own(res, "A")["owner_label_by_reference"], "A")
        self.assertEqual((own(res, "B")["classification"], own(res, "B")["credit_reason"]), ("valid", "recount_refused"))
        # the preliminary recount catches the JoinError itself (no exception leaves prefix_outcomes)
        row = V.M.prefix_outcomes(copy.deepcopy(j))["blocks"][0]
        self.assertEqual(row.get("known_links_join_refused"), text)
        self.assertNotEqual(row["status"], "recount_failed")

    def test_independent_fields(self):
        self.assertEqual(len(L.INDEPENDENT), 13)
        self.assertNotIn("reconciliation", L.INDEPENDENT)
        self.assertNotIn("coordinator_confirmation", L.INDEPENDENT)


class BaseTaint37(unittest.TestCase):
    """DESIGN_v37.md, sec. 9, item 1, on copies of the records of the second stored run of 3.6 (in memory)."""

    def test_wrong_reference_taints_the_recipient_journal_for_later_blocks(self):
        j = V.M.load_dir(ST36)[0]
        co = j["coordinator.jsonl"]
        blk = {r["control"]: r["block"] for r in co if r["event"] == "declare_block"}
        decl = {(r["block"], r["side"]): r for r in co if r["event"] == "declare"}
        b = blk["S4"]
        rc = rec_journal(j)
        d = next(r for r in rc if r["event"] == "deadline_covered" and r["task"] == decl[(b, "additional")]["task"])
        c = next(r for r in co if r["event"] == "coverage_confirmed" and r["task"] == decl[(b, "regular")]["task"])
        c.update(covered_seq=d["seq"], covering_seq=d["covering_seq"], since_open_mono_ns=d["since_open_mono_ns"])
        T35.reseal(co)
        res = V.evaluate_journals_v36(j)
        self.assertEqual(res["integrity"]["journals_without_integrity"], [rc[0]["clock_id"]])
        got = {(t["control"], t["label"]): (t["state"]["outcome"], t["state"]["reason_code"]) for t in res["v36"]["tasks"]}
        for ctl in ("R4", "S4"):
            for lab in ("A", "B"):
                self.assertEqual(got[(ctl, lab)][0], "delivered", (ctl, lab))      # counted before the finding
        for ctl in ("R5", "S5", "R6", "S6", "R7", "S7"):
            for lab in ("A", "B"):
                self.assertEqual(got[(ctl, lab)], ("unknown", "journal_integrity"), (ctl, lab))
        clean = V.evaluate_journals_v36(V.M.load_dir(ST36)[0])
        self.assertEqual({t["state"]["outcome"] for t in clean["v36"]["tasks"] if t["control"] in ("R5", "S5", "R7")},
                         {"delivered"})


class FakeJournal:
    def __init__(self):
        self.recs, self.lock = [], threading.Lock()

    def write(self, event, **kw):
        with self.lock:
            r = {"event": event, "seq": len(self.recs) + 1, **kw}
            self.recs.append(r)
            return r


class Coordinator37Unit(unittest.TestCase):
    def test_scenarios_pass_and_wrong_ones_refused(self):
        for name in ("scenario_v37_binding.json", "scenario_v37_undetermined.json"):
            RC37.check_scenario(json.loads((STAND / name).read_text(encoding="utf-8")))
        good = json.loads((STAND / "scenario_v37_binding.json").read_text(encoding="utf-8"))
        changes = [lambda b: b.pop("open_stagger_ms"), lambda b: b.update(coverage_record_dropped="regular"),
                   lambda b: b.update(coverage_reference_neighbour="regular", coverage_owner_undetermined="regular"),
                   lambda b: b.update(coverage_reference_neighbour="neither"),
                   lambda b: b.update(session_layout="separate", coverage_owner_undetermined="regular")]
        for i, ch in enumerate(changes):
            with self.subTest(case=i):
                s = copy.deepcopy(good)
                ch(s["blocks"][1])
                with self.assertRaises(SystemExit):
                    RC37.check_scenario(s)

    def _co(self, kind, owner, replies, delays):
        co = RC37.Coordinator37.__new__(RC37.Coordinator37)
        co.j = FakeJournal()
        ids = {s: {"run_id": "r", "block": "b", "session": "s", "task": f"t{s[0]}", "operation": f"o{s[0]}"}
               for s in ("regular", "additional")}
        other = "additional" if owner == "regular" else "regular"
        co.f37 = {"kind": kind, "owner": ids[owner]["task"], "neighbour": ids[other]["task"],
                  "neighbour_operation": ids[other]["operation"], "replies": {},
                  "written": {ids[s]["task"]: threading.Event() for s in ids}}

        def call(role, msg, timeout=5.0):
            side = "regular" if msg["task"] == "tr" else "additional"
            time.sleep(delays[side])
            return {**{k: msg[k] for k in ("run_id", "block", "session", "task", "operation")}, **replies[side]}
        co.call = call
        th = [threading.Thread(target=co._await_coverage, args=(ids[s],)) for s in ("regular", "additional")]
        for t in th:
            t.start()
        for t in th:
            t.join(timeout=20)
        return co.j.recs, ids

    REPLIES = {"regular": {"status": "covered", "clock_id": "recipient-r", "covered_seq": 50, "covering_seq": 49,
                           "since_open_mono_ns": 3_100 * MS},
               "additional": {"status": "covered", "clock_id": "recipient-r", "covered_seq": 67, "covering_seq": 66,
                              "since_open_mono_ns": 3_050 * MS}}

    def test_reference_neighbour_owner_first_waits_for_the_neighbour(self):
        """Placement G: the owner (A) is covered first, waits for B's record, then writes its keys with B's reference."""
        recs, ids = self._co("coverage_reference_neighbour", "regular", self.REPLIES, {"regular": 0.0, "additional": 0.3})
        self.assertEqual([(r["event"], r["task"]) for r in recs],
                         [("coverage_confirmed", "ta"), ("coverage_confirmed", "tr")])
        a = recs[1]
        self.assertEqual({k: a[k] for k in V.KEY}, ids["regular"])
        self.assertEqual((a["recipient_clock_id"], a["covered_seq"], a["covering_seq"], a["since_open_mono_ns"]),
                         ("recipient-r", 67, 66, 3_050 * MS))
        self.assertEqual(recs[0]["covered_seq"], 67)

    def test_reference_neighbour_owner_second(self):
        recs, ids = self._co("coverage_reference_neighbour", "additional", self.REPLIES,
                             {"regular": 0.0, "additional": 0.2})
        self.assertEqual([r["task"] for r in recs], ["tr", "ta"])
        self.assertEqual(({k: recs[1][k] for k in V.KEY}, recs[1]["covered_seq"]), (ids["additional"], 50))

    def test_neighbour_unavailable(self):
        rep = {**self.REPLIES, "additional": {"status": "timeout"}}
        recs, _ = self._co("coverage_reference_neighbour", "regular", rep, {"regular": 0.0, "additional": 0.1})
        got = sorted((r["event"], r["task"], r.get("reason")) for r in recs)
        self.assertEqual(got, [("coverage_unconfirmed", "ta", "reply:timeout"),
                               ("coverage_unconfirmed", "tr", "fault:neighbour_reply_unavailable")])

    def test_owner_undetermined_record(self):
        recs, ids = self._co("coverage_owner_undetermined", "regular", self.REPLIES, {"regular": 0.0, "additional": 0.1})
        a = next(r for r in recs if r["task"] == "tr")
        self.assertEqual((a["operation"], a["session"], a["covered_seq"]), ("oa", "s", 50))

    def test_expectation_files_declared_in_the_design(self):
        design = (STAND / "DESIGN_v37.md").read_text(encoding="utf-8")
        for name in ("expected_v37_binding.json", "expected_v37_undetermined.json"):
            self.assertIn(hashlib.sha256((STAND / name).read_bytes()).hexdigest(), design, name)

    def test_no_machine_paths_in_the_new_files(self):
        marks = ["claude" + "-checks", "C:" + "/Users", "F:" + "/claude"]
        files = [STAND / n for n in ("DESIGN_v37.md", "run_controls_v37.py", "evaluate_v37.py", "reference_v37.py",
                                     "scenario_v37_binding.json", "expected_v37_binding.json",
                                     "scenario_v37_undetermined.json", "expected_v37_undetermined.json")]
        files += [p for d in (BIND, UNDET) if d.is_dir() for p in d.rglob("*") if p.is_file()]
        files.append(Path(__file__))
        for p in files:
            text = p.read_text(encoding="utf-8", errors="replace")
            for m in marks:
                self.assertNotIn(m, text, p.name)


def _stored_journals(d):
    return V.M.load_dir(d)[0]


class _StoredCommon:
    DIR = None
    SET = None

    def setUp(self):
        if not (self.DIR / "admission.json").is_file():
            self.fail(f"stored run {self.DIR.name} is missing")
        self.exp_raw = (self.DIR / "expected.json").read_bytes()
        self.stored = json.loads((self.DIR / "expectations.json").read_text(encoding="utf-8"))

    def test_admission_reproduced_byte_for_byte(self):
        self.assertEqual(L.dumps(L.evaluate_dir(self.DIR)).encode("utf-8"), (self.DIR / "admission.json").read_bytes())

    def test_declared_files_and_sha_in_run_start(self):
        scen, exp = RC37.SETS[self.SET]
        self.assertEqual(self.exp_raw, (STAND / exp).read_bytes())
        self.assertEqual((self.DIR / "scenario.json").read_bytes(), (STAND / scen).read_bytes())
        rs = next(r for r in _stored_journals(self.DIR)["coordinator.jsonl"] if r["event"] == "run_start")
        self.assertEqual(rs["expectations_sha256"], hashlib.sha256(self.exp_raw).hexdigest())
        self.assertEqual(self.stored["expected_sha256"], rs["expectations_sha256"])
        self.assertEqual(rs["scenario_sha256"], hashlib.sha256((self.DIR / "scenario.json").read_bytes()).hexdigest())

    def test_expectations_recomputed(self):
        ev = (json.loads((self.DIR / "evaluation.json").read_text(encoding="utf-8"))
              if (self.DIR / "evaluation.json").is_file() else None)
        adm = json.loads((self.DIR / "admission.json").read_text(encoding="utf-8"))
        refusal = None
        if (self.DIR / "refusal_v36.txt").is_file():
            refusal = (self.DIR / "refusal_v36.txt").read_text(encoding="utf-8").strip()[len("REFUSED: "):]
        checks = RC37.check_expectations(ev, adm, json.loads(self.exp_raw), {
            "evaluate_v36": self.stored["evaluate_v36_exit"], "evaluate_v37": self.stored["evaluate_v37_exit"]}, refusal)
        self.assertEqual(json.loads(json.dumps(checks)), self.stored["checks"])
        self.assertEqual(adm["exit"], self.stored["evaluate_v37_exit"])

    def test_fault_records_as_declared(self):
        j = _stored_journals(self.DIR)
        co = j["coordinator.jsonl"]
        scen = json.loads((self.DIR / "scenario.json").read_text(encoding="utf-8"))
        blk = {r["control"]: r["block"] for r in co if r["event"] == "declare_block"}
        decl = {(r["block"], r["side"]): r for r in co if r["event"] == "declare"}
        starts = {r["block"]: r["seq"] for r in co if r["event"] == "block_start"}
        want, got = [], []
        for b in scen["blocks"]:
            for kind in L.FAULT_KINDS:
                if b.get(kind):
                    want.append([b["control"], kind, decl[(blk[b["control"]], b[kind])]["task"]])
        for r in co:
            if r["event"] == "fault_injected":
                got.append([next(c for c, x in blk.items() if x == r["block"]), r["kind"], r["task"]])
                self.assertLess(r["seq"], starts[r["block"]])
        self.assertEqual(sorted(got), sorted(want))

    def test_recipient_journals_carry_the_real_keys(self):
        j = _stored_journals(self.DIR)
        co = j["coordinator.jsonl"]
        declared = {tuple(r[k] for k in V.KEY) for r in co if r["event"] == "declare"}
        n = 0
        for name, recs in j.items():
            if not name.startswith("recipient-"):
                continue
            for r in recs:
                if all(isinstance(r.get(k), str) for k in V.KEY):
                    n += 1
                    self.assertIn(tuple(r[k] for k in V.KEY), declared, f"{name}:{r['seq']}")
        self.assertGreater(n, 0)
        recipients = [name for name in j if name.startswith("recipient-")]
        self.assertEqual(len(recipients), len([r for r in co if r["event"] == "declare_block"]))
        for name, recs in j.items():
            self.assertEqual(recs[0]["journal_format"], "stand-v3.6", name)


class Stored37Binding(_StoredCommon, unittest.TestCase):
    DIR = BIND
    SET = "binding"

    def test_evaluation_reproduced_byte_for_byte(self):
        self.assertEqual(V.M.dumps(V.evaluate_dir(self.DIR)).encode("utf-8"),
                         (self.DIR / "evaluation.json").read_bytes())

    def test_admission_summary(self):
        adm = json.loads((self.DIR / "admission.json").read_text(encoding="utf-8"))
        s = adm["summary"]
        self.assertEqual((s["coverage_confirmed"], s["credited"], s["transfers"], s["erroneous_admissions_v37"]),
                         (16, 12, 0, 0))
        self.assertEqual({k: v for k, v in s["classification"].items() if v}, {"valid": 12, "cross_task": 4})

    def test_credited_and_admitted_records_checked_without_classify(self):
        """A check of the stored result that does not use classify(), credit() or own_valid() of the layer (added
        after the run, verifier finding V1-1): taken from the declaration, the fault_injected records and the
        recipient journals directly.  A record named in a fault_injected for owner X, or one whose reference is not
        X's own recipient deadline_covered with the same covering_seq and since_open_mono_ns, is not X's own
        confirmation."""
        j = _stored_journals(self.DIR)
        co = j["coordinator.jsonl"]
        adm = json.loads((self.DIR / "admission.json").read_text(encoding="utf-8"))
        key = lambda r: tuple(r.get(k) for k in V.KEY)  # noqa: E731
        decl = {r["task"]: key(r) for r in co if r["event"] == "declare"}
        side = {(r["block"], r["side"]): r["task"] for r in co if r["event"] == "declare"}
        block_of = {r["control"]: r["block"] for r in co if r["event"] == "declare_block"}
        faulty_owner = {(r["block"], r["task"]) for r in co if r["event"] == "fault_injected"}
        rec = {(r["clock_id"], r["seq"]): r for name, recs in j.items() if name.startswith("recipient-") for r in recs}
        cc = {f"{r['clock_id']}:{r['seq']}": r for r in co if r["event"] == "coverage_confirmed"}
        credited = {row["event_id"]: row["credited_to"] for row in adm["ownership"]}
        self.assertEqual(set(credited), set(cc))

        def own_confirmation(c, task):
            named = rec.get((c.get("recipient_clock_id"), c.get("covered_seq")))
            return (named is not None and named["event"] == "deadline_covered" and key(c) == decl[task]
                    and key(named) == decl[task] and named.get("covering_seq") == c.get("covering_seq")
                    and named.get("since_open_mono_ns") == c.get("since_open_mono_ns")
                    and (c["block"], task) not in faulty_owner)

        per_task = {}
        for e, c in cc.items():
            t = credited[e]
            if t is not None:
                self.assertTrue(own_confirmation(c, t), e)
                per_task[t] = per_task.get(t, 0) + 1
            if (c["block"], c["task"]) in faulty_owner:
                self.assertIsNone(t, e)
                named = rec[(c["recipient_clock_id"], c["covered_seq"])]
                self.assertNotEqual(key(named), decl[c["task"]], e)
                neighbours = {decl[t2] for (b2, _), t2 in side.items() if b2 == c["block"] and t2 != c["task"]}
                self.assertIn(key(named), neighbours, e)
        self.assertEqual(set(per_task.values()), {1})
        self.assertEqual(len(per_task), len(decl) - len(faulty_owner))
        # what the rule-3.7 trace admits at block_end is exactly the independently checked confirmation of the task
        for x in adm["admission"]:
            b = block_of[x["control"]]
            for s in V.SIDES:
                t = side[(b, s)]
                got = x["rules"]["v37"]["tasks"][L.LABEL[s]]["admitted_at_block_end"]
                want = [e for e, c in cc.items() if c["block"] == b and own_confirmation(c, t)]
                self.assertEqual(sorted(got), sorted(want), (x["control"], s))


class Stored37Undetermined(_StoredCommon, unittest.TestCase):
    DIR = UNDET
    SET = "undetermined"

    def test_refusal_reproduced(self):
        with self.assertRaises(V.M.JoinError) as cm:
            V.evaluate_dir(self.DIR)
        self.assertEqual((self.DIR / "refusal_v36.txt").read_text(encoding="utf-8"), f"REFUSED: {cm.exception}\n")
        self.assertFalse((self.DIR / "evaluation.json").exists())
        adm = json.loads((self.DIR / "admission.json").read_text(encoding="utf-8"))
        self.assertEqual(adm["evaluate_v36"]["refusal"]["text"], str(cm.exception))
        self.assertEqual((adm["summary"]["credited"], adm["exit"]), (0, 2))
        self.assertRegex(str(cm.exception), r"^coverage_confirmed coordinator-[0-9a-f]+:\d+ names an undeclared task$")


class Reference37(unittest.TestCase):
    """reference_v37.py (Codex message 72): the reference of every coverage confirmation at the moment of the
    decision, recounted from the stored journals of both runs of 3.7."""

    def test_stored_reference_reproduced_byte_for_byte(self):
        for d in (BIND, UNDET):
            self.assertEqual(REF.dumps(REF.evaluate_dir(d)).encode("utf-8"), (d / "reference.json").read_bytes(),
                             d.name)

    def test_each_fault_record_names_a_record_already_claimed_by_its_task(self):
        res = REF.evaluate_dir(BIND)
        faulty = [x for x in res["records"] if x["fault_record"]]
        self.assertEqual(sorted((x["control"], x["owner_by_keys"]) for x in faulty),
                         [("F8", "B"), ("F9", "A"), ("G8", "A"), ("G9", "B")])
        for x in faulty:
            self.assertEqual(x["named"]["event"], "deadline_covered", x["control"])
            self.assertNotIn(x["named"]["owner_by_reference"], (None, x["owner_by_keys"]), x["control"])
            self.assertEqual(len(x["prior_claims"]), 1, x["control"])
            p = x["prior_claims"][0]
            self.assertEqual(p["owner_by_keys"], x["named"]["owner_by_reference"], x["control"])
            self.assertGreater(p["ms_before"], 0, x["control"])
            self.assertEqual(int(p["event_id"].rsplit(":", 1)[1]), int(x["event_id"].rsplit(":", 1)[1]) - 1,
                             x["control"])       # the neighbour's own record is the one just before the faulty record
            self.assertTrue(x["named_known_before"], x["control"])
        others = [x for x in res["records"] if not x["fault_record"]]
        self.assertEqual(len(others), 12)
        self.assertTrue(all(not x["prior_claims"] and not x["named_known_before"] for x in others))
        self.assertTrue(all(x["named"]["owner_by_reference"] == x["owner_by_keys"] for x in others))

    def test_undetermined_record_has_no_owner_and_no_earlier_claim(self):
        res = REF.evaluate_dir(UNDET)
        faulty = [x for x in res["records"] if x["fault_record"]]
        self.assertEqual(len(faulty), 1)
        x = faulty[0]
        self.assertEqual((x["control"], x["owner_by_keys"]), ("U10", None))
        self.assertEqual(x["named"]["owner_by_reference"], "A")
        self.assertEqual(x["prior_claims"], [])
        self.assertEqual(res["summary"]["fault_records_owner_undetermined"], 1)
        self.assertEqual(res["summary"]["fault_records_naming_another_task"], 0)


@unittest.skipUnless(T36.can_bind(), "127.0.0.1 cannot be bound: processes not started (a skip is not a pass)")
class Processes37(unittest.TestCase):
    def test_r8_g8_live(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "run"
            r = subprocess.run(T.PY + [str(STAND / "run_controls_v37.py"), str(out), "--set", "binding",
                                       "--only", "R8,G8"],
                               cwd=str(STAND), capture_output=True, text=True, encoding="utf-8", timeout=300)
            self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
            adm = json.loads((out / "admission.json").read_text(encoding="utf-8"))
            self.assertEqual(adm["summary"]["erroneous_admissions_v37"], 0)
            cls = {(x["control"], x["task_label"]): x["classification"] for x in adm["ownership"]}
            self.assertEqual(cls, {("R8", "A"): "valid", ("R8", "B"): "valid", ("G8", "A"): "cross_task",
                                   ("G8", "B"): "valid"})
            self.assertEqual(adm["recipient_keys"]["recipient_clocks"], 2)


if __name__ == "__main__":
    unittest.main()
