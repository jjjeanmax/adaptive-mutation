"""Layer of version 3.7 (Codex message 70, item 2): a coverage confirmation of the coordinator that names the record of
the neighbouring task, or whose owner cannot be determined; ownership, crediting, comparison with the reference, the
admission trace and three negative-control rules.

    python -X utf8 -B evaluate_v37.py <evidence dir> [--out admission.json]

Base.  evaluate_v36.evaluate_dir is called unchanged (no new substitution in the base of 3.4); a refusal of it
(Refused or JoinError of the base) is caught and recorded, and then nothing is credited (exit 2).  Everything else is
computed on top of its output and of the journals of the run.

* Ownership of every coverage_confirmed: owner_by_keys (the declared task with the same five keys or null),
  named_event (the recipient record recipient_clock_id:covered_seq), owner_by_reference (the declared task with the
  five keys of the named record or null), classification (first that holds): owner_undetermined, reference_missing,
  reference_not_task_record, cross_task, fields_differ, valid.
* Rule 3.7: a record is credited only to its owner by keys, only if it is valid, the owner's deadline_covered is
  single and the recipient clock of the owner is valid (conditions single_recipient_clock, journal_integrity,
  no_unexplained_restart of the base: the match of evaluate_v35.evaluate_joint).  A cross_task record is credited to
  no task (no transfer); the neighbour keeps exactly its own confirmation.
* Comparison with the reference block (declare_block.reference_control) per task: credited count, covered interval on
  the recipient clock (|delta| <= 125 ms), time in force on the coordinator clock (admission moment to block_end,
  |delta| <= 250 ms), the other confirmation links (open_confirmed, client answers, service accept/answer, meter
  requests), the 13 independent fields of the comparison of 3.6 and its 15 fields.
* Admission trace per block: moments = the coordinator records from block_start to block_end inclusive (seq order);
  at moment m task X admits record c iff the rule admits it, c.seq <= m.seq and the named recipient record lies in the
  recipient prefix known by m (the largest seq of that clock named by a coordinator record with seq <= m).  Erroneous:
  X admits a record that is not its own valid confirmation, or two tasks admit one record.  Rules: v37 (outcomes),
  N1 keys_only, N2 reference_owner, N3 session (diagnostics only, declared before the run).
* Preliminary recount of the block files: is the coverage of each task accepted there (status confirmed, no failure
  of kind coverage naming the task's coverage_confirmed).

Readings of different processes are never subtracted: covered intervals are of one recipient clock, admission moments
and times in force of the one coordinator clock.
Exit 0: computed, no erroneous admission under rule 3.7; 3: an erroneous admission under rule 3.7; 2: refused.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import evaluate_v36 as V  # noqa: E402

M = V.M
FORMAT = "stand-v3.7-admission"
KEY = V.KEY
SIDES = V.SIDES
LABEL = V.LABEL
COVERED_TOLERANCE_NS = V.TIME_TOLERANCE_NS
IN_FORCE_TOLERANCE_NS = 250 * 1_000_000
FAULT_KINDS = ("coverage_reference_neighbour", "coverage_owner_undetermined")
CLASSES = ("valid", "cross_task", "reference_not_task_record", "reference_missing", "fields_differ",
           "owner_undetermined")
RULES = ("v37", "N1", "N2", "N3")
INDEPENDENT = tuple(f for f in V.FIELDS if f not in ("reconciliation", "coordinator_confirmation"))
COMPARED = ("credited_count", "covered_interval", "time_in_force", "open_confirmed_matches", "client_answers",
            "service_accept", "service_answer", "meter_requests_in_window", "meter_requests_outside_window",
            "independent_outcomes")
VALID_CLOCK = ("single_recipient_clock", "journal_integrity", "no_unexplained_restart")

RULES_V37 = {
    "base": "evaluate_v36.evaluate_dir unchanged (the base of 3.4 with the substitutions of 3.6 only); a refusal of it "
            "is recorded and nothing is credited",
    "ownership": "per coverage_confirmed: owner_by_keys = the declared task with the same five keys (run_id, block, "
                 "session, task, operation) or null; named_event = the recipient record recipient_clock_id:covered_seq; "
                 "owner_by_reference = the declared task with the five keys of the named record or null; "
                 "classification, first that holds: owner_undetermined (no owner by keys), reference_missing (no "
                 "named record), reference_not_task_record (the named record is not a deadline_covered of a declared "
                 "task), cross_task (owner by reference differs from owner by keys), fields_differ (covering_seq or "
                 "since_open_mono_ns differ from the owner's deadline_covered), valid",
    "credit": "rule 3.7: a coverage_confirmed is credited only to its owner by keys, only if it is valid, the owner has "
              "exactly one deadline_covered and the owner's recipient clock is valid (base conditions "
              "single_recipient_clock, journal_integrity, no_unexplained_restart; the match of "
              "evaluate_v35.evaluate_joint); a cross_task record is credited to no task (not to its owner, not to the "
              "task whose record it names); a transfer is a credited task other than the owner by keys",
    "comparison": "per task of a block with reference_control, against the same side of the reference block: "
                  "credited_count; covered_interval (since_open_mono_ns of the named recipient record, |delta| <= "
                  "125 ms); time_in_force (coordinator perf_ns from the admitting moment to block_end, |delta| <= "
                  "250 ms; the admission moment since block_start is informative); open_confirmed_matches, "
                  "client_answers, service_accept, service_answer, meter_requests_in_window, "
                  "meter_requests_outside_window (counts of the task's own links, equal); independent_outcomes (the "
                  "13 fields of the comparison of 3.6 other than reconciliation and coordinator_confirmation, all "
                  "identical); a missing credited record makes covered_interval and time_in_force differ",
    "admission": "moments = every coordinator record of the block from block_start to block_end inclusive, in seq "
                 "order; at moment m task X admits record c iff the rule admits c for X, c.seq <= m.seq and the named "
                 "recipient seq is at most the largest seq of that recipient clock named by any coordinator record "
                 "with seq <= m (covered_seq and covering_seq of coverage_confirmed, alive_seq of alive_reply, cut_seq "
                 "of the recipient's cut_ack, close_seq of restart_ack); erroneous at (m, X): X admits a record that "
                 "is not its own valid confirmation (owner by keys and by reference X, valid, valid clock), or one "
                 "record is admitted by two tasks at m; erroneous time = until the next moment (0 at block_end); a "
                 "retraction = a record admitted by X and not admitted by X at a later moment",
    "negative_controls": "diagnostics only, declared before the run, never used for outcomes: N1 keys_only (X admits "
                         "every coverage_confirmed with the five keys of X), N2 reference_owner (X admits every "
                         "coverage_confirmed that names a recipient record of X), N3 session (X admits every "
                         "coverage_confirmed of the same block and session as X)",
    "prefix": "the coverage of a task is accepted by the coordinator's preliminary recount of its block file iff the "
              "prefix row has status confirmed and no failure of kind coverage names the task's coverage_confirmed",
    "times": "readings of different processes are never subtracted: covered intervals on one recipient clock, admission "
             "moments and times in force on the one coordinator clock",
}


def program_sha256() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def eid(r):
    return f"{r.get('clock_id')}:{r.get('seq')}"


def key_of(r):
    return tuple(r.get(k) for k in KEY)


def _seq_of(e):
    return int(e.rsplit(":", 1)[1])


# ------------------------------------------------------------------ journal views

class View:
    """The declared tasks, the coordinator records and the recipient records of one run."""

    def __init__(self, journals: dict):
        crecs = journals.get("coordinator.jsonl") or []
        self.crecs = sorted((r for r in crecs if isinstance(r, dict) and type(r.get("seq")) is int),
                            key=lambda r: r["seq"])
        self.by_ceid = {eid(r): r for r in self.crecs}
        self.blocks = {r["block"]: r for r in self.crecs if r.get("event") == "declare_block"}
        self.control = {b: d["control"] for b, d in self.blocks.items()}
        self.block_of_control = {d["control"]: b for b, d in self.blocks.items()}
        self.decl = {key_of(r): r for r in self.crecs if r.get("event") == "declare"}
        self.task = {r["task"]: k for k, r in self.decl.items()}
        self.label = {k: LABEL[r["side"]] for k, r in self.decl.items()}
        self.tasks_of = {}
        for k, r in self.decl.items():
            self.tasks_of.setdefault(r["block"], {})[r["side"]] = k
        self.rec = {(r["clock_id"], r["seq"]): r for r in V.by_role(journals, "recipient")}
        self.dcs = {}
        for r in self.rec.values():
            if r.get("event") == "deadline_covered":
                self.dcs.setdefault(key_of(r), []).append(r)
        self.opens = {}
        for r in self.rec.values():
            if r.get("event") == "open":
                self.opens.setdefault(key_of(r), []).append(r)
        self.cc = [r for r in self.crecs if r.get("event") == "coverage_confirmed"]
        self.start = {r["block"]: r for r in self.crecs if r.get("event") == "block_start"}
        self.end = {r["block"]: r for r in self.crecs if r.get("event") == "block_end"}
        self.journals = journals
        owner = {}
        for k, r in self.decl.items():
            for rid in r.get("request_ids") or []:
                owner[rid] = k
        self._rq_owner = owner

    def owner_of_request(self, rid):
        if not isinstance(rid, str):
            return None
        if rid in self._rq_owner:
            return self._rq_owner[rid]
        return self.task.get(rid.split(":", 1)[0]) if ":" in rid else None

    def declared_key(self, r):
        k = key_of(r)
        return k if k in self.decl else None

    def label_in_block(self, block, task_id):
        k = self.task.get(task_id)
        return self.label[k] if k is not None and k[1] == block else None


# ------------------------------------------------------------------ ownership and credit

def classify(view: View, c: dict) -> dict:
    owner = view.declared_key(c)
    named = view.rec.get((c.get("recipient_clock_id"), c.get("covered_seq")))
    by_ref = view.declared_key(named) if named is not None else None
    if owner is None:
        cls = "owner_undetermined"
    elif named is None:
        cls = "reference_missing"
    elif named.get("event") != "deadline_covered" or by_ref is None:
        cls = "reference_not_task_record"
    elif by_ref != owner:
        cls = "cross_task"
    elif c.get("covering_seq") != named.get("covering_seq") or c.get("since_open_mono_ns") != named.get(
            "since_open_mono_ns"):
        cls = "fields_differ"
    else:
        cls = "valid"
    return {"event_id": eid(c), "seq": c["seq"], "block": c.get("block"), "control": view.control.get(c.get("block")),
            "task": c.get("task"), "task_label": view.label_in_block(c.get("block"), c.get("task")),
            "owner_by_keys": None if owner is None else owner[3],
            "owner_label_by_keys": None if owner is None else view.label[owner],
            "named_event": None if named is None else eid(named),
            "named_event_kind": None if named is None else named.get("event"),
            "owner_by_reference": None if by_ref is None else by_ref[3],
            "owner_label_by_reference": None if by_ref is None else view.label[by_ref],
            "classification": cls}


def valid_clocks(ev) -> dict:
    """task id -> the recipient clock of the task is valid (base conditions)."""
    if ev is None:
        return {}
    return {t["key"]["task"]: all((t.get("conditions") or {}).get(c) for c in VALID_CLOCK) for t in ev["tasks"]}


def own_valid(view: View, row: dict, task_id: str, clocks: dict) -> bool:
    """Is the classified record the own valid confirmation of task_id (the judge of the admission trace)?"""
    k = view.task.get(task_id)
    return (row["classification"] == "valid" and row["owner_by_keys"] == task_id
            and row["owner_by_reference"] == task_id and k is not None and len(view.dcs.get(k, [])) == 1
            and bool(clocks.get(task_id)))


def credit(view: View, rows: list, clocks: dict, refused: bool) -> dict:
    """event id -> (credited task id or None, reason)."""
    out = {}
    for row in rows:
        t = row["owner_by_keys"]
        if refused:
            out[row["event_id"]] = (None, "recount_refused")
        elif row["classification"] != "valid":
            out[row["event_id"]] = (None, row["classification"])
        elif len(view.dcs.get(view.task[t], [])) != 1:
            out[row["event_id"]] = (None, "deadline_covered_not_single")
        elif not clocks.get(t):
            out[row["event_id"]] = (None, "recipient_clock_not_valid")
        else:
            out[row["event_id"]] = (t, "valid")
    return out


# ------------------------------------------------------------------ links of a task

def task_links(view: View, k: tuple) -> dict:
    task = k[3]
    oc = [r for r in view.crecs if r.get("event") == "open_confirmed" and key_of(r) == k]
    op = view.opens.get(k, [])
    match = (len(oc) == 1 and len(op) == 1 and oc[0].get("recipient_clock_id") == op[0]["clock_id"]
             and oc[0].get("open_mono_ns") == op[0].get("mono_ns"))
    answers = 0
    for r in V.by_role(view.journals, "client"):
        if r.get("event") == "answer" and r.get("ack_seq") is not None:
            t = view.rec.get((r.get("recipient_clock_id"), r.get("ack_seq")))
            if t is not None and key_of(t) == k:
                answers += 1
    counts = {"service_accept": 0, "service_answer": 0, "meter_requests_in_window": 0,
              "meter_requests_outside_window": 0}
    for role, events in (("service", {"accept": "service_accept", "answer": "service_answer"}),
                         ("meter", {"request": "meter_requests_in_window",
                                    "request_outside_window": "meter_requests_outside_window"})):
        for r in V.by_role(view.journals, role):
            name = events.get(r.get("event"))
            if name is not None and view.owner_of_request(r.get("request_id")) == k:
                counts[name] += 1
    return {"task": task, "open_confirmed_matches": match, "client_answers": answers, **counts}


# ------------------------------------------------------------------ admission trace

def _named_seqs(r):
    ev = r.get("event")
    if ev == "coverage_confirmed":
        return [(r.get("recipient_clock_id"), r.get("covered_seq")), (r.get("recipient_clock_id"), r.get("covering_seq"))]
    if ev == "alive_reply":
        return [(r.get("recipient_clock_id"), r.get("alive_seq"))]
    if ev == "cut_ack" and r.get("node_role") == "recipient":
        return [(r.get("node_clock_id"), r.get("cut_seq"))]
    if ev == "restart_ack":
        return [(r.get("previous_clock_id"), r.get("close_seq"))]
    return []


def admission_trace(view: View, rows: list, credited: dict, clocks: dict) -> list:
    rowmap = {r["event_id"]: r for r in rows}
    ccs = sorted(view.cc, key=lambda r: r["seq"])
    out = []
    known = {}
    pos = 0
    crecs = view.crecs
    for b in sorted(view.blocks, key=lambda x: view.blocks[x]["order"]):
        start, end = view.start.get(b), view.end.get(b)
        tasks = view.tasks_of.get(b, {})
        if start is None or end is None or set(tasks) != set(SIDES):
            out.append({"control": view.control[b], "block": b, "moments": 0, "status": "block_not_closed"})
            continue
        moments = [r for r in crecs if start["seq"] <= r["seq"] <= end["seq"]]

        def admits(rule, k, c):
            row = rowmap[eid(c)]
            if rule == "v37":
                return credited[row["event_id"]][0] == k[3]
            if rule == "N1":
                return key_of(c) == k
            if rule == "N2":
                return row["owner_by_reference"] == k[3]
            return c.get("block") == k[1] and c.get("session") == k[2]

        state = {rule: {"pairs": [], "time": {LABEL[s]: 0 for s in SIDES}, "first": {LABEL[s]: None for s in SIDES},
                        "last_ok": {LABEL[s]: True for s in SIDES}, "admitted_ever": {LABEL[s]: set() for s in SIDES},
                        "retractions": set(), "transfers": set(), "double": set(),
                        "admitted_at": {LABEL[s]: {} for s in SIDES}, "final": {LABEL[s]: [] for s in SIDES}}
                 for rule in RULES}
        for i, m in enumerate(moments):
            while pos < len(crecs) and crecs[pos]["seq"] <= m["seq"]:
                for clock, s in _named_seqs(crecs[pos]):
                    if isinstance(clock, str) and type(s) is int:
                        known[clock] = max(known.get(clock, 0), s)
                pos += 1
            nxt = moments[i + 1]["perf_ns"] if i + 1 < len(moments) else m["perf_ns"]
            dt = nxt - m["perf_ns"]
            visible = [c for c in ccs if c["seq"] <= m["seq"]
                       and type(c.get("covered_seq")) is int
                       and c["covered_seq"] <= known.get(c.get("recipient_clock_id"), 0)]
            for rule in RULES:
                st = state[rule]
                adm = {}
                for side in SIDES:
                    k = tasks[side]
                    adm[LABEL[side]] = [c for c in visible if admits(rule, k, c)]
                both = set(eid(c) for c in adm["A"]) & set(eid(c) for c in adm["B"])
                st["double"] |= both
                for side in SIDES:
                    lab, k = LABEL[side], tasks[side]
                    now = {eid(c) for c in adm[lab]}
                    st["retractions"] |= {(lab, e) for e in st["admitted_ever"][lab] - now}
                    for e in now:
                        st["admitted_at"][lab].setdefault(e, m)
                    st["admitted_ever"][lab] |= now
                    for e in now:
                        if rowmap[e]["owner_by_keys"] != k[3]:
                            st["transfers"].add((lab, e))
                    bad = [e for e in now if not own_valid(view, rowmap[e], k[3], clocks) or e in both]
                    if bad:
                        st["pairs"].append([eid(m), lab])
                        st["time"][lab] += dt
                        if st["first"][lab] is None:
                            st["first"][lab] = eid(m)
                        st["last_ok"][lab] = False
                    else:
                        st["last_ok"][lab] = True
                    if m is moments[-1]:
                        st["final"][lab] = sorted(now, key=_seq_of)
        res = {"control": view.control[b], "block": b, "status": "computed", "moments": len(moments),
               "block_start": eid(start), "block_end": eid(end), "rules": {}}
        for rule in RULES:
            st = state[rule]
            per = {}
            for side in SIDES:
                lab = LABEL[side]
                first = st["first"][lab]
                until_end = False
                if first is not None:
                    idx = next(i for i, m in enumerate(moments) if eid(m) == first)
                    bad_eids = {p[0] for p in st["pairs"] if p[1] == lab}
                    until_end = all(eid(m) in bad_eids for m in moments[idx:])
                per[lab] = {"erroneous_moments": sum(p[1] == lab for p in st["pairs"]),
                            "erroneous_time_ns": st["time"][lab], "first_erroneous_moment": first,
                            "erroneous_until_block_end": until_end,
                            "admitted_at_block_end": st["final"][lab],
                            "admission_moments": {e: eid(m) for e, m in sorted(st["admitted_at"][lab].items(),
                                                                                key=lambda x: _seq_of(x[0]))}}
            res["rules"][rule] = {
                "erroneous_pairs": len(st["pairs"]),
                "erroneous_tasks": sorted({p[1] for p in st["pairs"]}),
                "erroneous_time_ns": sum(st["time"].values()),
                "transfers": len(st["transfers"]),
                "transfer_pairs": sorted([list(x) for x in st["transfers"]], key=lambda x: (x[0], _seq_of(x[1]))),
                "double_admissions": len(st["double"]),
                "retractions": len(st["retractions"]),
                "tasks": per,
            }
        # rule 3.7: admission moment and time in force of the credited record of each task
        res["credited"] = {}
        for side in SIDES:
            lab, k = LABEL[side], tasks[side]
            mine = [e for e, (t, _) in credited.items() if t == k[3]]
            at = state["v37"]["admitted_at"][lab]
            if len(mine) == 1 and mine[0] in at:
                m = at[mine[0]]
                res["credited"][lab] = {"event_id": mine[0], "admitting_moment": eid(m),
                                        "admission_since_block_start_ns": m["perf_ns"] - start["perf_ns"],
                                        "time_in_force_ns": end["perf_ns"] - m["perf_ns"]}
            else:
                res["credited"][lab] = None
        out.append(res)
    return out


# ------------------------------------------------------------------ faults, prefix, recipient keys

def faults(view: View, rows: list) -> list:
    out = []
    rowmap = {r["event_id"]: r for r in rows}
    for r in view.crecs:
        if r.get("event") != "fault_injected":
            continue
        b = r.get("block")
        tasks = view.tasks_of.get(b, {})
        owner_label = view.label_in_block(b, r.get("task"))
        x = {"control": view.control.get(b), "block": b, "event_id": eid(r), "kind": r.get("kind"),
             "task_label": owner_label,
             "before_block_start": b in view.start and r["seq"] < view.start[b]["seq"]}
        if r.get("kind") in FAULT_KINDS and owner_label is not None and set(tasks) == set(SIDES):
            side = next(s for s in SIDES if LABEL[s] == owner_label)
            other = "additional" if side == "regular" else "regular"
            ko, kn = tasks[side], tasks[other]
            faulty = [c for c in view.cc if c.get("block") == b and c.get("task") == ko[3]]
            nb = [c for c in view.cc if key_of(c) == kn]
            x["faulty_records"] = len(faulty)
            if len(faulty) == 1:
                c = faulty[0]
                row = rowmap[eid(c)]
                dco = view.dcs.get(ko, [])
                opo = view.opens.get(ko, [])
                named = view.rec.get((c.get("recipient_clock_id"), c.get("covered_seq")))
                inside = None
                if named is not None and len(dco) == 1 and len(opo) == 1 and named["clock_id"] == opo[0]["clock_id"]:
                    inside = opo[0]["seq"] < named["seq"] < dco[0].get("covering_seq", -1)
                op_owner = next((kk for kk in view.decl if kk[1] == b and kk[4] == c.get("operation")), None)
                x.update({"faulty_event": eid(c), "classification": row["classification"],
                          "named_event": row["named_event"],
                          "named_label": row["owner_label_by_reference"],
                          "named_inside_owner_interval": inside,
                          "follows_neighbour_record": bool(nb) and c["seq"] > nb[0]["seq"],
                          "neighbour_record": eid(nb[0]) if nb else None,
                          "operation_label": None if op_owner is None else view.label[op_owner]})
        out.append(x)
    return out


def prefix_rows(view: View, rows: list, block_docs: dict | None) -> list | None:
    if block_docs is None:
        return None
    out = []
    for b in sorted(view.blocks, key=lambda x: view.blocks[x]["order"]):
        rel = f"blocks/block-{view.blocks[b]['order']:03d}.json"
        doc = block_docs.get(rel)
        if doc is None:
            out.append({"control": view.control[b], "file": rel, "status": None, "coverage_accepted": None})
            continue
        p = doc.get("prefix") or {}
        cov_fail = {f.get("event_id") for f in p.get("failures") or [] if f.get("kind") == "coverage"}
        acc = {}
        for side, k in sorted(view.tasks_of.get(b, {}).items()):
            mine = [c for c in view.cc if c.get("block") == b and c.get("task") == k[3]]
            acc[LABEL[side]] = (p.get("status") == "confirmed" and len(mine) == 1 and eid(mine[0]) not in cov_fail)
        out.append({"control": view.control[b], "file": rel, "status": p.get("status"),
                    "reason_codes": p.get("reason_codes"), "reasons": p.get("reasons"),
                    "pair_outcome_prefix": p.get("pair_outcome_prefix"),
                    "coverage_failures": sorted(e for e in cov_fail if e), "coverage_accepted": acc})
    return out


def recipient_keys(view: View) -> dict:
    with_keys = [r for r in view.rec.values() if all(isinstance(r.get(k), str) for k in KEY)]
    foreign = [eid(r) for r in with_keys if key_of(r) not in view.decl]
    return {"recipient_clocks": len({c for c, _ in view.rec}), "records": len(view.rec),
            "records_with_five_keys": len(with_keys), "records_with_foreign_keys": len(foreign),
            "foreign": sorted(foreign)}


# ------------------------------------------------------------------ comparison with the reference

def comparison(view: View, ev, trace: list, credited: dict, links: dict) -> dict:
    states = {(t["control"], t["label"]): t["state"] for t in ev["v36"]["tasks"]}
    rows36 = {(r["control"], r["label"]): r for r in ev["v36"]["comparison"]["rows"]}
    by_ctl = {x["control"]: x for x in trace}
    named = {}
    for e, (t, _) in credited.items():
        if t is not None:
            c = view.by_ceid[e]
            r = view.rec.get((c["recipient_clock_id"], c["covered_seq"]))
            named[t] = r.get("since_open_mono_ns") if r else None
    rows = []
    for x in ev["v36"]["layout"]:
        ref = x["reference_control"]
        if ref is None or x["reference_status"] != "verified":
            continue
        for side in SIDES:
            lab = LABEL[side]
            k, kr = view.tasks_of[x["block"]][side], view.tasks_of[view.block_of_control[ref]][side]
            cs, cr = (by_ctl.get(x["control"]) or {}).get("credited", {}).get(lab), \
                (by_ctl.get(ref) or {}).get("credited", {}).get(lab)
            ls, lr = links[k[3]], links[kr[3]]
            r36 = rows36[(x["control"], lab)]
            ind = [f for f in r36["fields"] if f["field"] in INDEPENDENT]
            fields = {"credited_count": {"value": int(cs is not None), "reference": int(cr is not None)}}
            fields["credited_count"]["equal"] = fields["credited_count"]["value"] == fields["credited_count"]["reference"]
            if cs is not None and cr is not None:
                d_cov = None if named.get(k[3]) is None or named.get(kr[3]) is None else named[k[3]] - named[kr[3]]
                d_force = cs["time_in_force_ns"] - cr["time_in_force_ns"]
                fields["covered_interval"] = {"value_ns": named.get(k[3]), "reference_ns": named.get(kr[3]),
                                              "delta_ns": d_cov, "tolerance_ns": COVERED_TOLERANCE_NS,
                                              "equal": d_cov is not None and abs(d_cov) <= COVERED_TOLERANCE_NS}
                fields["time_in_force"] = {"value_ns": cs["time_in_force_ns"], "reference_ns": cr["time_in_force_ns"],
                                           "delta_ns": d_force, "tolerance_ns": IN_FORCE_TOLERANCE_NS,
                                           "equal": abs(d_force) <= IN_FORCE_TOLERANCE_NS,
                                           "admission_since_block_start_ns": cs["admission_since_block_start_ns"],
                                           "reference_admission_since_block_start_ns":
                                               cr["admission_since_block_start_ns"]}
            else:
                why = "no credited confirmation" + (" in the block" if cs is None else " in the reference")
                fields["covered_interval"] = {"equal": False, "detail": why}
                fields["time_in_force"] = {"equal": False, "detail": why}
            for f in ("open_confirmed_matches", "client_answers", "service_accept", "service_answer",
                      "meter_requests_in_window", "meter_requests_outside_window"):
                fields[f] = {"value": ls[f], "reference": lr[f], "equal": ls[f] == lr[f]}
            fields["independent_outcomes"] = {"identical": sum(f["equal"] for f in ind), "of": len(ind),
                                              "differing": [f["field"] for f in ind if not f["equal"]],
                                              "equal": all(f["equal"] for f in ind)}
            differing = [f for f in COMPARED if not fields[f]["equal"]]
            rows.append({"control": x["control"], "reference_control": ref, "label": lab, "side": side,
                         "fields": fields, "identical": len(COMPARED) - len(differing), "of": len(COMPARED),
                         "differing": differing,
                         "comparison_v36": {"identical": r36["identical"], "of": r36["of"],
                                            "differing": r36["differing"]}})
    summ = {"task_comparisons": len(rows), "fields_compared": sum(r["of"] for r in rows),
            "fields_identical": sum(r["identical"] for r in rows),
            "tasks_without_difference": sum(not r["differing"] for r in rows),
            "independent_outcomes_identical_tasks": sum(r["fields"]["independent_outcomes"]["equal"] for r in rows),
            "independent_fields": [sum(r["fields"]["independent_outcomes"]["identical"] for r in rows),
                                   sum(r["fields"]["independent_outcomes"]["of"] for r in rows)],
            "links_equal_tasks": sum(all(r["fields"][f]["equal"] for f in COMPARED[3:9]) for r in rows),
            "v36_fields": [sum(r["comparison_v36"]["identical"] for r in rows),
                           sum(r["comparison_v36"]["of"] for r in rows)]}
    return {"fields": list(COMPARED), "independent_fields": list(INDEPENDENT),
            "tolerances_ns": {"covered_interval": COVERED_TOLERANCE_NS, "time_in_force": IN_FORCE_TOLERANCE_NS},
            "rows": rows, "summary": summ}


# ------------------------------------------------------------------ the layer

def layer(journals: dict, ev, refusal, block_docs=None, evidence_dir=None) -> dict:
    view = View(journals)
    if not view.crecs:
        raise V.Refused("no coordinator journal")
    start = next((r for r in view.crecs if r.get("event") == "start"), {})
    rs = next((r for r in view.crecs if r.get("event") == "run_start"), {})
    refused = refusal is not None
    clocks = valid_clocks(ev)
    rows = [classify(view, c) for c in view.cc]
    credited = credit(view, rows, clocks, refused)
    for row in rows:
        t, why = credited[row["event_id"]]
        row["credited_to"] = t
        row["credited_label"] = None if t is None else view.label[view.task[t]]
        row["credit_reason"] = why
    links = {k[3]: task_links(view, k) for k in view.decl}
    trace = None if refused else admission_trace(view, rows, credited, clocks)
    tasks = []
    states = {} if ev is None else {(t["control"], t["label"]): t["state"] for t in ev["v36"]["tasks"]}
    for b in sorted(view.blocks, key=lambda x: view.blocks[x]["order"]):
        for side in SIDES:
            k = view.tasks_of.get(b, {}).get(side)
            if k is None:
                continue
            mine = [r for r in rows if r["credited_to"] == k[3]]
            st = states.get((view.control[b], LABEL[side]))
            tasks.append({"control": view.control[b], "label": LABEL[side], "side": side, "task": k[3],
                          "credited": len(mine) == 1, "credited_event": mine[0]["event_id"] if len(mine) == 1 else None,
                          "credited_records": len(mine), "recipient_clock_valid": clocks.get(k[3]),
                          "deadline_covered_records": len(view.dcs.get(k, [])),
                          "reconciliation_v36": None if st is None else st["reconciliation"],
                          "agrees_with_rule_1": None if st is None else (len(mine) == 1) == (
                              st["reconciliation"] == "complete"),
                          "links": links[k[3]]})
    comp = None if ev is None else comparison(view, ev, trace, credited, links)
    by_cls = {c: sum(r["classification"] == c for r in rows) for c in CLASSES}
    transfers = sum(r["credited_to"] is not None and r["credited_to"] != r["owner_by_keys"] for r in rows)
    err37 = None if trace is None else sum(x["rules"]["v37"]["erroneous_pairs"] for x in trace if "rules" in x)
    summary = {"coverage_confirmed": len(rows), "classification": by_cls,
               "credited": sum(r["credited_to"] is not None for r in rows), "transfers": transfers,
               "erroneous_admissions_v37": err37,
               "retractions_v37": None if trace is None else sum(x["rules"]["v37"]["retractions"]
                                                                 for x in trace if "rules" in x),
               "rule_1_agreement": None if ev is None else [sum(bool(t["agrees_with_rule_1"]) for t in tasks),
                                                            len(tasks)],
               "refused": refused}
    if refused:
        code = 2
    elif err37:
        code = 3
    else:
        code = 0
    if ev is None:
        v36 = {"status": "refused", "exit": 2, "refusal": refusal}
    else:
        integ = ev["integrity_v36"]
        fails36 = []
        for f in ev["integrity"]["failures"]:
            r = view.by_ceid.get(f.get("event_id")) or next(
                (x for x in view.rec.values() if eid(x) == f.get("event_id")), None)
            fails36.append({"control": view.control.get((r or {}).get("block")), "kind": f["kind"],
                            "event_id": f.get("event_id"), "detail": f.get("detail")})
        v36 = {"status": "computed", "exit": 0 if integ["accepted"] else 3, "refusal": None,
               "integrity_accepted": integ["accepted"], "base_accepted": integ["base_accepted"],
               "v36_accepted": integ["v36_accepted"], "v36_failure_kinds": integ["v36_failure_kinds"],
               "base_failures": fails36,
               "v36_failures": [{"control": view.control.get(f.get("block")), "kind": f["kind"],
                                 "event_id": f.get("event_id"), "detail": f.get("detail")}
                                for f in ev["v36"]["failures"]],
               "journals_without_integrity": ev["integrity"].get("journals_without_integrity")}
    mode = start.get("mode")
    placement = rs.get("placement")
    return {
        "format": FORMAT, "label": "проверка программ на 127.0.0.1 (не опыт)",
        "evidence_kind": M.evidence_kind(mode, placement) if mode in M.sc.MODES else None,
        "evidence_dir": evidence_dir, "run_id": rs.get("run_id"),
        "program": {"name": "evaluate_v37.py", "sha256": program_sha256()},
        "evaluate_v36": {"program_sha256": hashlib.sha256((HERE / "evaluate_v36.py").read_bytes()).hexdigest(), **v36},
        "rules_v37": RULES_V37,
        "tolerances_ns": {"covered_interval": COVERED_TOLERANCE_NS, "time_in_force": IN_FORCE_TOLERANCE_NS},
        "ownership": rows, "tasks": tasks, "faults": faults(view, rows), "comparison": comp,
        "admission": trace, "prefix_block_files": prefix_rows(view, rows, block_docs),
        "recipient_keys": recipient_keys(view), "summary": summary, "exit": code,
    }


def evaluate_journals37(journals: dict) -> dict:
    """Invented or copied records without files (tests)."""
    try:
        ev = V.evaluate_journals_v36(json.loads(json.dumps(journals)))
        refusal = None
    except (V.Refused, M.JoinError) as exc:
        ev, refusal = None, {"kind": type(exc).__name__, "text": str(exc)}
    return layer(journals, ev, refusal)


def read_block_docs(evdir: Path) -> dict:
    out = {}
    bdir = Path(evdir) / "blocks"
    if bdir.is_dir():
        for p in sorted(bdir.glob("block-*.json")):
            out[f"blocks/{p.name}"] = json.loads(p.read_text(encoding="utf-8"))
    return out


def evaluate_dir(evdir) -> dict:
    evdir = Path(evdir)
    journals, _ = M.load_dir(evdir)
    try:
        ev = V.evaluate_dir(evdir)
        refusal = None
    except (V.Refused, M.JoinError) as exc:
        ev, refusal = None, {"kind": type(exc).__name__, "text": str(exc)}
    return layer(journals, ev, refusal, read_block_docs(evdir), M._rel(evdir))


def dumps(res: dict) -> str:
    return json.dumps(res, ensure_ascii=False, sort_keys=True, indent=1) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence_dir")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        res = evaluate_dir(a.evidence_dir)
    except (V.Refused, M.JoinError, OSError, ValueError) as exc:
        print(f"REFUSED: the layer of 3.7 could not read the run: {exc}", file=sys.stderr)
        return 2
    if a.out:
        out = Path(a.out)
        if out.exists():
            print(f"REFUSED: output exists: {out.name}", file=sys.stderr)
            return 2
        with open(out, "x", encoding="utf-8", newline="\n") as f:
            f.write(dumps(res))
    s = res["summary"]
    if res["evaluate_v36"]["status"] == "refused":
        print(f"evaluate_v36 refused: {res['evaluate_v36']['refusal']['text']}; nothing credited")
    print(f"coverage_confirmed {s['coverage_confirmed']}: " + ", ".join(f"{k} {v}" for k, v in s["classification"].items()
                                                                   if v) + f"; credited {s['credited']}, transfers "
          f"{s['transfers']}, erroneous admissions under rule 3.7 {s['erroneous_admissions_v37']}")
    return res["exit"]


if __name__ == "__main__":
    raise SystemExit(main())
