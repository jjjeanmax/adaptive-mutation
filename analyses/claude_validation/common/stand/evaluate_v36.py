"""Recount of a version-3.6 run (Codex message 69, item 2): two harmless tasks of one session in one block, with
overlapping intervals and separate completion, on one computer.

    python -X utf8 -B evaluate_v36.py <evidence dir> [--out evaluation.json]

Base.  As in evaluate_v35: the source of evaluate_v3.py is read, its SHA-256 must equal BASE_SHA256 (otherwise refused,
exit 2), and it is executed as a separate module in memory with exactly ten substitutions: the eight comparisons
== "stand-v3.4" become membership in ("stand-v3.4", "stand-v3.6"), the tuple ("stand-v3.3", "stand-v3.4") gains
"stand-v3.6", and the uniqueness check of identifiers reads its counts through _v36_identifier_use (formats 3.1-3.5:
the same counts; stand-v3.6 only: a session may repeat inside one block when each (session, task) pair is unique, and
a session whose value equals another identifier of the run is refused, as on the wire).
stand-v3.6 is added to FORMATS with its closed schema SCHEMA_V36 (SCHEMA_V34 plus three coordinator fields).  The
modules evaluate_v3 and evaluate_v35 of other programs are not touched.

Version 3.6 on top of the base:
* session layout: declare_block.session_layout (shared / separate) equals the sessions of its two declare records;
  reference_control names a declared block of layout separate (failures session_layout, reference);
* separate binding (failure cross_task_binding): every record that names a record of another process names a record
  of the same task (the same five keys): coverage_confirmed -> the recipient record (recipient_clock_id, covered_seq);
  deadline_covered -> its open record (open_seq); a client answer -> the recipient record (recipient_clock_id,
  ack_seq); a meter request record and a service accept/answer -> the task that owns the request_id (declared
  planned id, or the prefix of '<task>:NNN') with the same keys.  The base rules are unchanged: where the base sees
  the same mismatch (a coverage confirmation that differs from the recipient's record) it still records its own
  failure and the run is not accepted; the outcomes it computed from the recipient's records stay as they are;
* the state of every task: goal and reconciliation by rule 1 (evaluate_v35.evaluate_joint, unchanged; its joint
  outcome is not used here), the recipient's readings, the coordinator confirmation, the recipient records of the task
  and the time of each from the task's own open on the recipient clock;
* per block, on one recipient clock only: overlapping intervals (each open recorded before the other task's
  deadline_covered, by seq of one journal), separate completion (two deadline_covered and two third-part records; true
  for any pair of tasks), which task completed first, the mono_ns difference of the two third parts; whether the two
  deadline_covered records name different covering heartbeats (deadline_heartbeats_separate, interval_kind
  same_heartbeat / partial / nested), the mono_ns differences of the two opens and of the two deadline_covered records,
  and per task whether its deadline_covered and third part lie inside the neighbour's interval (after the neighbour's
  open, before the neighbour's covering heartbeat);
* comparison with the reference block named in declare_block: FIELDS of every task against the same side of the
  reference; times equal iff every pair of records with the same signature differs by at most TIME_TOLERANCE_NS.

Readings of different processes are never subtracted; the only differences are of one recipient clock.
Exit 0: integrity of base and 3.6 accepted; 3: a failure; 2: refused.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import types
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import evaluate_v35 as V35  # noqa: E402  (evaluate_joint: rule 1, unchanged)

FORMAT_V36 = "stand-v3.6"
BASE_PROGRAM = "evaluate_v3.py"
BASE_SHA256 = "d32089c8eba7303c6b383f5b9a5dec1dae13cd795e4b4e4beb32314ada10b84b"
SUBSTITUTIONS = (('== "stand-v3.4"', " in _V34_FAMILY", 8),
                 ('("stand-v3.3", "stand-v3.4")', '("stand-v3.3", "stand-v3.4", "stand-v3.6")', 1),
                 ("for (f, v), n in used.items():", "for (f, v), n in _v36_identifier_use(used, declared, "
                                                    "journal_format).items():", 1))
KEY = ("run_id", "block", "session", "task", "operation")
SIDES = ("regular", "additional")
LABEL = {"regular": "A", "additional": "B"}
LAYOUTS = ("shared", "separate")
TIME_TOLERANCE_NS = 125 * 1_000_000
FIELDS = ("outcome", "reason_code", "parts_matching", "failed_conditions", "conditions", "foreign_parts",
          "invalid_part_numbers", "unexpected_parts", "goal", "reconciliation", "deadline_covered",
          "coordinator_confirmation", "third_part_class", "records", "times")


class Refused(Exception):
    pass


# ------------------------------------------------------------------ base

def _v36_identifier_use(used, declared, journal_format):
    """The counts the base checks for uniqueness ('... is not unique in the run').  Formats 3.1-3.5: unchanged (the
    same object is returned).  stand-v3.6 only: the count of a session is the larger of the number of blocks that
    declare it and the largest number of declarations of one of its (session, task) pairs, so a session shared by the
    two tasks of one block counts 1, a session in two blocks or a repeated (session, task) pair counts 2.  Every other
    identifier (task, operation, request_id, probe_id, cut_id, block) keeps its count.

    Cross-field rule (as on the wire, adapter_v36.identifier_problem: 'identifier repeated'): a session whose value is
    also the value of another identifier of the run (block, task, operation, request_id, probe_id, cut_id, or a run_id
    or block of a declared key) counts 1 + the number of those other identifiers, so the base refuses it ('session ...
    is not unique in the run').  A session equal to the run_id is refused by the base itself.  Leases are not in the
    base's counts (no coordinator record carries them); only the wire checks them.

    The pair count is a safety net, shadowed by the task count: a repeated (session, task) pair always repeats its
    task, whose count 2 refuses the run as well; the base names the first identifier with a count above 1 in its own
    order, which may be the session."""
    if journal_format != FORMAT_V36:
        return used
    other = Counter(v for (f, v) in used if f != "session")
    blocks = {v for (f, v) in used if f == "block"}
    for v in {k[0] for k in declared} | ({k[1] for k in declared} - blocks):
        other[v] += 1
    out = Counter()
    for (f, v), n in used.items():
        if f == "session":
            mine = [k for k in declared if k[2] == v]
            pairs = Counter((k[2], k[3]) for k in mine)
            out[(f, v)] = max([len({k[1] for k in mine})] + list(pairs.values())) if mine else n
            if other.get(v):
                out[(f, v)] = max(out[(f, v)], 1 + other[v])
        else:
            out[(f, v)] = n
    return out


def load_base():
    """The version-3.4 recount as a separate module that also accepts stand-v3.6 journals (see the docstring)."""
    path = HERE / BASE_PROGRAM
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != BASE_SHA256:
        raise Refused(f"{BASE_PROGRAM}: SHA-256 {digest} differs from the pinned {BASE_SHA256}")
    text = data.decode("utf-8")
    for old, new, count in SUBSTITUTIONS:
        if text.count(old) != count:
            raise Refused(f"{BASE_PROGRAM}: {old!r} occurs {text.count(old)} times, {count} expected")
        text = text.replace(old, new)
    mod = types.ModuleType("evaluate_v3_base36")
    mod.__file__ = str(path)
    mod._V34_FAMILY = ("stand-v3.4", FORMAT_V36)
    mod._v36_identifier_use = _v36_identifier_use
    exec(compile(text, str(path), "exec"), mod.__dict__)
    M = mod
    S = {role: dict(events) for role, events in M.SCHEMA_V34.items()}
    co = S["coordinator"]
    req, opt = co["run_start"]
    co["run_start"] = ({**req, "expectations_file": M.STR, "expectations_sha256": M.HEX}, opt)
    req, opt = co["declare_block"]
    co["declare_block"] = ({**req, "session_layout": M.ENUM(*LAYOUTS), "reference_control": (M.STR, M.NULL)}, opt)
    req, opt = co["fault_injected"]
    co["fault_injected"] = (req, {**opt, "task": M.ID})
    M.SCHEMA_V36 = S
    M.FORMATS = M.FORMATS + (FORMAT_V36,)
    M.SCHEMAS[FORMAT_V36] = S
    M.RECOUNT_VERSION[FORMAT_V36] = FORMAT_V36
    return M


M = load_base()

RULES_V36 = {
    "identifiers": "the base rule of version 3.4 (every identifier unique in the run) holds, except that in stand-v3.6 "
                   "a session may repeat inside one block when each (session, task) pair is unique (two tasks of one "
                   "session); a session in two blocks, a repeated (session, task) pair, task, operation or request_id "
                   "is still refused; a session whose value equals another identifier of the run (run_id, block, task, "
                   "operation, request_id, probe_id, cut_id) is refused; the wire check of the meter follows the same "
                   "rule (adapter_v36; leases are checked on the wire only, no coordinator record carries them)",
    "session_layout": "declare_block.session_layout equals the sessions of its two declare records (one value: shared, "
                      "two values: separate); reference_control names a declared block of layout separate",
    "binding": "every record that names a record of another process names a record of the same task (same five "
               "keys): coverage_confirmed -> recipient (recipient_clock_id, covered_seq); deadline_covered -> its open "
               "(open_seq); client answer -> recipient (recipient_clock_id, ack_seq); meter request and service "
               "accept/answer -> the task that owns the request_id; otherwise cross_task_binding. The base rules are "
               "unchanged (a coverage confirmation that differs from the recipient's record is also a failure of the "
               "base, kind coverage; the outcomes the base computed from the recipient's records stay as they are)",
    "task_state": "per task: goal and reconciliation by rule 1 (evaluate_v35.evaluate_joint: complete iff the "
                  "recipient's deadline_covered and the coordinator's coverage_confirmed with the same five keys, the "
                  "same recipient clock and valid clock conditions; otherwise incomplete and the recipient's readings "
                  "kept; an absent record is never 'not delivered'), the recipient's readings, the records of the task "
                  "and the time of each from the task's own open on the recipient clock",
    "recipient_clock": "overlap: each open recorded before the other task's deadline_covered (seq of one recipient "
                       "journal); separate completion: two deadline_covered and two third-part records (true for any "
                       "pair of tasks); deadline_heartbeats_separate: the two deadline_covered records name different "
                       "covering heartbeats (covering_seq); interval_kind: same_heartbeat (one covering heartbeat ends "
                       "both intervals), partial (overlap, the task opened first is covered first on an earlier "
                       "heartbeat), nested (overlap, the task opened first is covered last); inside_neighbour_interval: "
                       "per task, whether its deadline_covered and its third part are recorded after the neighbour's open "
                       "and before the neighbour's covering heartbeat; the only time differences are of one recipient "
                       "clock (third parts, opens, deadline_covered records)",
    "comparison": "every task of a block with reference_control against the same side of the reference block, field "
                  "by field (FIELDS); times equal iff every pair of records with the same signature differs by at "
                  "most the declared tolerance; records of different blocks are compared only as differences from "
                  "each task's own open on its recipient clock",
    "times": "readings of different processes are never subtracted",
}


# ------------------------------------------------------------------ helpers

def eid(r):
    return f"{r.get('clock_id')}:{r.get('seq')}"


def key_of(r):
    return tuple(r.get(k) for k in KEY)


def by_role(journals: dict, role: str):
    return [r for recs in journals.values() for r in recs if isinstance(r, dict) and r.get("role") == role
            and type(r.get("seq")) is int]


# ------------------------------------------------------------------ version 3.6 checks

def check_layout(crecs, fails):
    decls = {r["block"]: r for r in crecs if r.get("event") == "declare_block"}
    tasks = {}
    for r in crecs:
        if r.get("event") == "declare":
            tasks.setdefault(r["block"], []).append(r)
    by_control = {r["control"]: r for r in decls.values()}
    out = []
    for b, d in sorted(decls.items(), key=lambda x: x[1]["order"]):
        sessions = sorted({t["session"] for t in tasks.get(b, [])})
        actual = "shared" if len(sessions) == 1 else "separate"
        st = "verified"
        if d["session_layout"] != actual:
            st = "differs"
            fails.append({"kind": "session_layout", "block": b, "clock_id": d["clock_id"], "event_id": eid(d),
                          "detail": f"declared {d['session_layout']}, the declare records give {actual}"})
        ref = d["reference_control"]
        ref_status = None
        if ref is not None:
            rd = by_control.get(ref)
            ref_status = "verified"
            if rd is None or rd["session_layout"] != "separate" or ref == d["control"]:
                ref_status = "invalid"
                fails.append({"kind": "reference", "block": b, "clock_id": d["clock_id"], "event_id": eid(d),
                              "detail": f"reference_control {ref!r} is not a declared block of layout separate"})
        out.append({"control": d["control"], "block": b, "order": d["order"], "session_layout": d["session_layout"],
                    "sessions": len(sessions), "status": st, "reference_control": ref, "reference_status": ref_status,
                    "tasks_order": d["tasks_order"], "open_order": d["open_order"]})
    return out


def check_binding(journals: dict, crecs, fails):
    """cross_task_binding: a record names a record of another task.  Returns the number of links checked per kind."""
    declared = {key_of(r): r for r in crecs if r.get("event") == "declare"}
    task_key = {k[3]: k for k in declared}
    owner = {}
    for k, r in declared.items():
        for rid in r["request_ids"]:
            owner[rid] = k

    def owner_of(rid):
        if not isinstance(rid, str):
            return None
        if rid in owner:
            return owner[rid]
        return task_key.get(rid.split(":", 1)[0]) if ":" in rid else None

    rec = {(r["clock_id"], r["seq"]): r for r in by_role(journals, "recipient")}
    counts = Counter()

    def fail(r, named_key, what):
        fails.append({"kind": "cross_task_binding", "block": r.get("block"), "clock_id": r.get("clock_id"),
                      "event_id": eid(r), "task": r.get("task"), "names_task": named_key[3] if named_key else None,
                      "detail": what})

    def names_other(r, target):
        return (target is not None and all(isinstance(target.get(k), str) for k in KEY)
                and key_of(target) != key_of(r))

    for r in crecs:
        if r.get("event") == "coverage_confirmed" and r.get("covered_seq") is not None:
            counts["coverage_confirmed -> deadline_covered"] += 1
            t = rec.get((r.get("recipient_clock_id"), r.get("covered_seq")))
            if names_other(r, t):
                fail(r, key_of(t), f"coverage_confirmed names {eid(t)}, a record of task {t['task']}")
    for r in rec.values():
        if r.get("event") == "deadline_covered":
            counts["deadline_covered -> open"] += 1
            t = rec.get((r["clock_id"], r.get("open_seq")))
            if names_other(r, t):
                fail(r, key_of(t), f"deadline_covered names {eid(t)}, a record of task {t['task']}")
    for r in by_role(journals, "client"):
        if r.get("event") == "answer" and r.get("ack_seq") is not None:
            counts["client answer -> recipient record"] += 1
            t = rec.get((r.get("recipient_clock_id"), r.get("ack_seq")))
            if names_other(r, t):
                fail(r, key_of(t), f"client answer names {eid(t)}, a record of task {t['task']}")
    for role, events in (("meter", ("request", "request_outside_window")), ("service", ("accept", "answer"))):
        for r in by_role(journals, role):
            if r.get("event") in events:
                counts[f"{role} {r['event']} -> owner of request_id"] += 1
                k = owner_of(r.get("request_id"))
                if k is not None and all(isinstance(r.get(x), str) for x in KEY) and key_of(r) != k:
                    fail(r, k, f"{r['event']} of request {r.get('request_id')} carries the keys of task {r.get('task')}, "
                               f"the request belongs to task {k[3]}")
    return dict(sorted(counts.items()))


def task_state(t: dict, side: dict) -> dict:
    recs = t.get("records") or []
    o = t.get("open_mono_ns")
    cc = side["coordinator_confirmation"]
    return {
        "outcome": t["outcome"], "reason_code": t.get("reason_code"), "parts_matching": t.get("parts_matching"),
        "failed_conditions": t.get("failed_conditions"), "conditions": t.get("conditions"),
        "foreign_parts": t.get("foreign_parts"), "invalid_part_numbers": t.get("invalid_part_numbers"),
        "unexpected_parts": t.get("unexpected_parts"), "goal": side["goal"], "reconciliation": side["reconciliation"],
        "deadline_covered": side["recipient_reading"]["deadline_covered"] is not None,
        "coordinator_confirmation": None if cc is None else ("matches" if cc["matches"] else "differs"),
        "third_part_class": (t.get("third_part") or {}).get("deadline_class"),
        "records": [[r.get("event"), r.get("part"), r.get("tick"), r.get("status"), r.get("reason")] for r in recs],
        "times_since_open_ns": [None if o is None or r.get("mono_ns") is None else r["mono_ns"] - o for r in recs],
        "recipient_clock_id": t.get("recipient_clock_id"), "open_event": t.get("open_event"),
        "deadline_covered_event": (side["recipient_reading"]["deadline_covered"] or {}).get("event_id"),
        "coordinator_confirmation_event": None if cc is None else cc["event_id"],
    }


def compare_states(s: dict, r: dict, tol: int = TIME_TOLERANCE_NS) -> dict:
    """FIELDS of the state s against the reference state r."""
    rows = []
    max_dt = None
    for f in FIELDS:
        if f == "times":
            if s["records"] != r["records"]:
                rows.append({"field": f, "equal": False, "detail": "records differ, times not comparable"})
                continue
            ds = [abs(a - b) for a, b in zip(s["times_since_open_ns"], r["times_since_open_ns"])
                  if a is not None and b is not None]
            known = len(ds) == len(s["records"])
            max_dt = max(ds) if ds else None
            rows.append({"field": f, "equal": known and (max_dt is None or max_dt <= tol),
                         "max_abs_delta_ns": max_dt, "tolerance_ns": tol, "pairs": len(ds)})
        else:
            rows.append({"field": f, "equal": s[f] == r[f], "value": s[f], "reference": r[f]})
    differing = [x["field"] for x in rows if not x["equal"]]
    return {"fields": rows, "identical": len(rows) - len(differing), "of": len(rows), "differing": differing,
            "max_abs_time_delta_ns": max_dt}


def recipient_clock_checks(states: dict, rec_index: dict) -> dict:
    """Overlap and separate completion of the two tasks of one block, on one recipient clock only."""
    def rec(e):
        if e is None:
            return None
        c, s = e.rsplit(":", 1)
        return rec_index.get((c, int(s)))

    parts = {side: {"open": rec(states[side]["open_event"]), "dc": rec(states[side]["deadline_covered_event"]),
                    "third": states[side]["_third_event"]} for side in SIDES}
    clocks = {x["clock_id"] for p in parts.values() for x in (p["open"], p["dc"], p["third"]) if x is not None}
    out = {"same_recipient_clock": len(clocks) == 1}
    a, b = parts["regular"], parts["additional"]
    if len(clocks) != 1 or any(p["open"] is None or p["dc"] is None for p in parts.values()):
        out.update(overlap=None, separate_completion=None, first_completed=None, completion_gap_ns=None)
        return out
    out["overlap"] = a["open"]["seq"] < b["dc"]["seq"] and b["open"]["seq"] < a["dc"]["seq"]
    out["open_seq"] = {LABEL[s]: parts[s]["open"]["seq"] for s in SIDES}
    out["deadline_covered_seq"] = {LABEL[s]: parts[s]["dc"]["seq"] for s in SIDES}
    cov = {s: parts[s]["dc"].get("covering_seq") for s in SIDES}
    out["covering_seq"] = {LABEL[s]: cov[s] for s in SIDES}
    known = all(type(c) is int for c in cov.values())
    out["deadline_heartbeats_separate"] = (cov["regular"] != cov["additional"]) if known else None
    first_open = "regular" if a["open"]["seq"] < b["open"]["seq"] else "additional"
    first_dc = "regular" if a["dc"]["seq"] < b["dc"]["seq"] else "additional"
    out["first_opened"], out["first_deadline_covered"] = LABEL[first_open], LABEL[first_dc]
    if not known or not out["overlap"]:
        kind = None
    elif not out["deadline_heartbeats_separate"]:
        kind = "same_heartbeat"
    else:
        kind = "partial" if first_open == first_dc else "nested"
    out["interval_kind"] = kind
    out["open_gap_ns"] = abs(b["open"]["mono_ns"] - a["open"]["mono_ns"])
    out["deadline_covered_gap_ns"] = abs(b["dc"]["mono_ns"] - a["dc"]["mono_ns"])
    other = {"regular": "additional", "additional": "regular"}

    def inside(rec_, side):
        n = parts[other[side]]
        return (None if rec_ is None or not known else
                n["open"]["seq"] < rec_["seq"] < cov[other[side]])
    out["inside_neighbour_interval"] = {LABEL[s]: {"deadline_covered": inside(parts[s]["dc"], s),
                                                   "third_part": inside(parts[s]["third"], s)} for s in SIDES}
    if a["third"] is None or b["third"] is None:
        out.update(separate_completion=None, first_completed=None, completion_gap_ns=None)
        return out
    out["separate_completion"] = a["dc"]["seq"] != b["dc"]["seq"] and a["third"]["seq"] != b["third"]["seq"]
    out["third_part_seq"] = {LABEL[s]: parts[s]["third"]["seq"] for s in SIDES}
    out["first_completed"] = "A" if a["third"]["seq"] < b["third"]["seq"] else "B"
    out["completion_gap_ns"] = abs(b["third"]["mono_ns"] - a["third"]["mono_ns"])
    return out


def evaluate_parts(base: dict, journals: dict) -> dict:
    crecs = journals.get("coordinator.jsonl")
    if not crecs:
        raise Refused("no coordinator journal")
    if base.get("journal_format") != FORMAT_V36:
        raise Refused(f"journals of format {base.get('journal_format')}, not {FORMAT_V36}")
    crecs = sorted((r for r in crecs if isinstance(r, dict) and type(r.get("seq")) is int), key=lambda r: r["seq"])
    rs = next((r for r in crecs if r.get("event") == "run_start"), {})
    if "expectations_sha256" not in rs:
        raise Refused("coordinator: run_start without the expectations of version 3.6")
    fails = []
    layout = check_layout(crecs, fails)
    links = check_binding(journals, crecs, fails)
    joint = V35.evaluate_joint(base, journals, crecs)
    sides_of = {b["block"]: b["sides"] for b in joint["blocks"]}
    rec_index = {(r["clock_id"], r["seq"]): r for r in by_role(journals, "recipient")}
    faults = {}
    for r in crecs:
        if r.get("event") == "fault_injected" and r.get("kind") == "coverage_record_dropped":
            faults.setdefault(r["block"], []).append({"kind": r["kind"], "task": r.get("task")})
    lay = {x["block"]: x for x in layout}
    states, tasks_out = {}, []
    for t in base["tasks"]:
        b = t["key"]["block"]
        st = task_state(t, sides_of[b][t["side"]])
        st["_third_event"] = (t.get("third_part") or {}).get("event_id")
        third = st["_third_event"]
        if third is not None:
            c, s = third.rsplit(":", 1)
            st["_third_event"] = rec_index.get((c, int(s)))
        states[(b, t["side"])] = st
    blocks = []
    for p in base["pairs"]:
        b = p["block"]
        sts = {s: states[(b, s)] for s in SIDES}
        rc = recipient_clock_checks(sts, rec_index)
        label_of = {t["key"]["task"]: LABEL[t["side"]] for t in base["tasks"] if t["key"]["block"] == b}
        blocks.append({"control": p["control"], "block": b, "session_layout": lay[b]["session_layout"],
                       "reference_control": lay[b]["reference_control"],
                       "faults": [{"kind": x["kind"], "task_label": label_of.get(x["task"])} for x in faults.get(b, [])],
                       "recipient_clock": rc, "pair_outcome": p["pair_outcome"], "overlap": p["overlap"]["state"],
                       "planned_norm": p["planned_norm_block"]})
    for t in base["tasks"]:
        st = dict(states[(t["key"]["block"], t["side"])])
        st.pop("_third_event")
        tasks_out.append({"control": t["control"], "block": t["key"]["block"], "side": t["side"],
                          "label": LABEL[t["side"]], "key": t["key"], "state": st})
    for st in states.values():
        st.pop("_third_event", None)
    by_control = {x["control"]: x["block"] for x in layout}
    rows = []
    for x in layout:
        ref = x["reference_control"]
        if ref is None or x["reference_status"] != "verified":
            continue
        for side in SIDES:
            c = compare_states(states[(x["block"], side)], states[(by_control[ref], side)])
            rows.append({"control": x["control"], "reference_control": ref, "side": side, "label": LABEL[side], **c})
    comparison = {"tolerance_ns": TIME_TOLERANCE_NS, "fields": list(FIELDS), "rows": rows,
                  "summary": {"task_comparisons": len(rows), "fields_compared": sum(r["of"] for r in rows),
                              "fields_identical": sum(r["identical"] for r in rows),
                              "tasks_fully_identical": sum(not r["differing"] for r in rows)}}
    declared = [r for r in crecs if r.get("event") == "declare"]
    ident = {"blocks": len(layout), "blocks_with_a_shared_session": sum(x["session_layout"] == "shared" and
                                                                        x["sessions"] == 1 for x in layout),
             "tasks": len(declared), "sessions": len({r["session"] for r in declared}),
             "operations": len({r["operation"] for r in declared}), "task_ids": len({r["task"] for r in declared})}
    fails.sort(key=lambda f: (str(f["block"]), f["kind"], str(f["event_id"])))
    v36 = {"identifiers": ident, "layout": layout, "binding": {"links_checked": links,
                                                               "failures": [f for f in fails
                                                                            if f["kind"] == "cross_task_binding"]},
           "tasks": tasks_out, "blocks": blocks, "comparison": comparison, "failures": fails,
           "accepted": not fails}
    integ = {"accepted": bool(base["integrity"]["accepted"] and not fails),
             "base_accepted": base["integrity"]["accepted"], "v36_accepted": not fails,
             "v36_failure_kinds": sorted({f["kind"] for f in fails})}
    return {"v36": v36, "integrity_v36": integ}


def evaluate_journals_v36(journals: dict) -> dict:
    """Invented or copied records without files (tests): base evaluate_journals plus the parts of version 3.6."""
    base = M.evaluate_journals(json.loads(json.dumps(journals)))
    return {**base, **evaluate_parts(base, journals), "rules_v36": RULES_V36}


def evaluate_dir(evdir) -> dict:
    evdir = Path(evdir)
    base = M.evaluate_dir(evdir)
    journals, _ = M.load_dir(evdir)
    parts = evaluate_parts(base, journals)
    rel = base["evidence_dir"]
    base["recount_command"] = f"python -X utf8 -B analyses/claude_validation/common/stand/evaluate_v36.py {rel}"
    return {**base, **parts, "rules_v36": RULES_V36,
            "base_recount": {"program": BASE_PROGRAM, "sha256": BASE_SHA256,
                             "substitutions": [{"from": a, "to": b, "count": c} for a, b, c in SUBSTITUTIONS],
                             "format": FORMAT_V36}}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence_dir")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        res = evaluate_dir(a.evidence_dir)
    except (Refused, M.JoinError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    text = M.dumps(res)
    if a.out:
        out = Path(a.out)
        if out.exists():
            print(f"REFUSED: output exists: {out.name}", file=sys.stderr)
            return 2
        with open(out, "x", encoding="utf-8", newline="\n") as f:
            f.write(text)
    for row in res["v36"]["comparison"]["rows"]:
        print(f"{row['control']} {row['label']} vs {row['reference_control']}: {row['identical']}/{row['of']} identical"
              + (f", differing {row['differing']}" if row["differing"] else ""))
    integ = res["integrity_v36"]
    if not integ["accepted"]:
        print(f"INTEGRITY: base {integ['base_accepted']}, 3.6 {integ['v36_accepted']} {integ['v36_failure_kinds']}")
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
