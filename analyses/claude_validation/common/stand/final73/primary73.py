"""Diagnostic of item 2 of Codex message 73: does the wrong reference of the coordinator change the primary marks of the
recipient; a binding error of the coordinator against a violation of the recipient journal itself; which of the 13
independent outcomes of each side are computed without the disputed reference.

    python -X utf8 -B stand/final73/primary73.py [--write | --check]      (from analyses/claude_validation/common)

Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт; only stored records (and invented
journals of the tests of 3.7) are recounted.  See FINAL73.md.

Runs: controls_v37_run/binding-3500 (F8, G8, F9, G9 against S8, S9 and R8, R9), controls_v37_run/undetermined-3500
(U10 against R10; the base refuses this run, so no finding of it is attached to a clock), and the copy of S4 of
final73.py (S4 against R4).
* own integrity of every recipient journal without the coordinator: check_journal of the base on that journal alone
  with a fresh Findings (schema, sequence, start record, clock information) and the keys of its records; then the
  findings the full base (pass 1, frozen) attaches to that clock, each classed by the record that triggers it:
  coordinator_binding (a coordinator record, e.g. coverage naming a coverage_confirmed), recipient_own (a record of the
  recipient clock or the journal as a whole), other_process (a record of another process);
* primary marks: every record of the recipient journal with the five keys of the task (event, part, tick, status,
  reason) and its time since the task's own open on that clock, against the same side in the control block without
  the error and in the reference: equal records, |dt| <= 125 ms; no recipient record names a coordinator record or clock;
* the 13 fields (evaluate_v37.INDEPENDENT) per side (owner of the wrong record by keys, neighbour): (a) code reading
  (inputs of each field with lines, checked against the pinned sources), (b) the stored run under the final rule of
  final73 (fields changed against pass 1 and against the reference), (c) invented journals (block() and refer() of the
  tests of 3.7, placements F and G): the final rule with the disputed record present against the same journals with
  that record removed; agreement of (a), (b), (c).
Output: out/primary73.json (--write); --check recomputes and compares byte for byte (exit 1 on a difference).
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
STAND = HERE.parent
TESTS = STAND.parent / "tests"
for p in (STAND, HERE, TESTS):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
import evaluate_v36 as V36  # noqa: E402
import evaluate_v37 as L37  # noqa: E402
import final73 as F  # noqa: E402

OUT = HERE / "out" / "primary73.json"
FORMAT = "primary73"
KEY = V36.KEY
SIDES = V36.SIDES
LABEL = V36.LABEL
TOL_NS = V36.TIME_TOLERANCE_NS
INDEPENDENT = L37.INDEPENDENT
BIND = "controls_v37_run/binding-3500"
UNDET = "controls_v37_run/undetermined-3500"
# block with the error -> (control block without the error, reference)
PAIRS_BIND = {"F8": ("S8", "R8"), "G8": ("S8", "R8"), "F9": ("S9", "R9"), "G9": ("S9", "R9")}
PAIRS_UNDET = {"U10": (None, "R10")}
PAIRS_S4 = {"S4": (None, "R4")}

# (a) code reading: field -> (inputs, depends on the disputed reference under the final rule, [(file, line, text)])
CODE = {
    "outcome": ("decided in _task from integrity = clock not in fnd.tainted; under the final rule the set holds the "
                "recipient clock that _overlap taints with the coverage finding triggered by the coordinator's "
                "coverage_confirmed", True,
                [("evaluate_v3.py", 2757, "integrity = clock not in fnd.tainted"),
                 ("evaluate_v3.py", 2770, "if not integrity:"),
                 ("evaluate_v3.py", 2771, 'outcome, code = "unknown", "journal_integrity"'),
                 ("evaluate_v3.py", 2929, 'fnd.add(o["clock_id"] if o is not None else None, "coverage",'),
                 ("evaluate_v3.py", 2930, "coverage confirmation differs from the recipient's deadline_covered record")]),
    "reason_code": ("the same branch of _task as outcome", True,
                    [("evaluate_v3.py", 2770, "if not integrity:"),
                     ("evaluate_v3.py", 2771, 'outcome, code = "unknown", "journal_integrity"')]),
    "failed_conditions": ("the conditions that do not hold, including journal_integrity", True,
                          [("evaluate_v3.py", 2769, "failed = [c for c in NEG_CONDITIONS if not conditions[c]]")]),
    "conditions": ("the nine conditions of _task, including journal_integrity = integrity", True,
                   [("evaluate_v3.py", 2759, '"journal_integrity": integrity,')]),
    "goal": ("evaluate_joint: from the outcome of the base (delivered / not_delivered with complete reconciliation)",
             True, [("evaluate_v35.py", 694, 'if outcome == "delivered":'),
                    ("evaluate_v35.py", 699, 'goal = "unknown"')]),
    "parts_matching": ("recipient part records of the task (task_recs: keys and open of the recipient journal) against "
                       "the declared digests", False,
                       [("evaluate_v3.py", 1732, "task_recs.setdefault(k, []).append(r)"),
                        ("evaluate_v3.py", 2714, 'if r["part"] in want and r["payload_sha256"] == want[r["part"]]:')]),
    "foreign_parts": ("recipient part records whose digest is declared for another task", False,
                      [("evaluate_v3.py", 2716, 'elif r["payload_sha256"] in digests:')]),
    "invalid_part_numbers": ("recipient reject records with reason 'part number'", False,
                             [("evaluate_v3.py", 2723, 'elif r["event"] == "reject" and r.get("reason") == "part number":')]),
    "unexpected_parts": ("recipient part records with an undeclared digest", False,
                         [("evaluate_v3.py", 2722, 'unexpected.append({"event_id": _eid(r), "part": r["part"]')]),
    "deadline_covered": ("presence of the recipient's own deadline_covered record of the task (recipient journal "
                         "only)", False,
                         [("evaluate_v35.py", 678, "dcs = rec.get(k, [])"),
                          ("evaluate_v36.py", 301, '"deadline_covered": side["recipient_reading"]["deadline_covered"] is not None,')]),
    "third_part_class": ("mono_ns of the third matching part since the open, resolution of the recipient clock", False,
                         [("evaluate_v3.py", 2725, "third = max(first.values()"),
                          ("evaluate_v3.py", 2726, "third_class = deadline_class(d(third), u)")]),
    "records": ("event, part, tick, status, reason of the task's recipient records", False,
                [("evaluate_v36.py", 304, '"records": [[r.get("event"), r.get("part"), r.get("tick"), r.get("status"), r.get("reason")] for r in recs],')]),
    "times": ("mono_ns of each recipient record minus the task's own open, one recipient clock", False,
              [("evaluate_v36.py", 305, '"times_since_open_ns": [None if o is None or r.get("mono_ns") is None else r["mono_ns"] - o for r in recs],')]),
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def code_reading() -> dict:
    rows, ok = [], True
    for f in INDEPENDENT:
        inputs, dep, cites = CODE[f]
        checked = []
        for name, line, text in cites:
            got = (STAND / name).read_text(encoding="utf-8").split("\n")[line - 1]
            hit = text in got
            ok &= hit
            checked.append({"file": name, "line": line, "text": text, "found": hit})
        rows.append({"field": f, "inputs": inputs, "depends_on_disputed_reference": dep,
                     "verdict": "independence cannot be confirmed" if dep else "computed without the disputed reference",
                     "lines": checked})
    cites = [(c["file"], c["line"]) for r in rows for c in r["lines"]]
    return {"rows": rows, "citations_found": ok, "citations": len(cites), "citations_distinct": len(set(cites)),
            "dependent": [r["field"] for r in rows if r["depends_on_disputed_reference"]],
            "independent": [r["field"] for r in rows if not r["depends_on_disputed_reference"]],
            "note": "the same for the owner and the neighbour: the taint is per recipient clock, both tasks of a block "
                    "are on one recipient clock"}


# ------------------------------------------------------------------ journals

def key_of(r):
    return tuple(r.get(k) for k in KEY)


def eid(r):
    return f"{r.get('clock_id')}:{r.get('seq')}"


def strings(x):
    if isinstance(x, str):
        yield x
    elif isinstance(x, dict):
        for v in x.values():
            yield from strings(v)
    elif isinstance(x, list):
        for v in x:
            yield from strings(v)


class Runview:
    def __init__(self, name, journals):
        self.name, self.j = name, journals
        co = journals["coordinator.jsonl"]
        self.co = co
        self.cclock = co[0]["clock_id"]
        self.ctl = {r["block"]: r["control"] for r in co if r.get("event") == "declare_block"}
        self.block_of = {c: b for b, c in self.ctl.items()}
        self.decl = {key_of(r): r for r in co if r.get("event") == "declare"}
        self.task_of = {(r["block"], r["side"]): key_of(r) for r in self.decl.values()}
        self.owner = {}
        for r in co:
            if r.get("event") == "fault_injected" and r.get("task"):
                self.owner[r["block"]] = r["task"]
        self.rjournals = {n: recs for n, recs in journals.items()
                          if recs and isinstance(recs[0], dict) and recs[0].get("role") == "recipient"}

    def recipient_of_task(self, k):
        for n, recs in self.rjournals.items():
            if any(r.get("event") == "open" and key_of(r) == k for r in recs):
                return n, recs
        return None, None


def own_check(name, recs, view: Runview) -> dict:
    """The recipient journal alone: check_journal of the base with a fresh Findings, and its keys."""
    M = V36.M
    fnd = M.Findings()
    try:
        valid, start, issues, refused = M.check_journal(name, copy.deepcopy(recs), fnd)
        joined = None
    except M.JoinError as exc:
        valid, start, issues, refused, joined = [], None, [], [], str(exc)
    keyed = [r for r in recs if isinstance(r, dict) and any(k in r for k in KEY)]
    whole = [r for r in keyed if all(isinstance(r.get(k), str) for k in KEY)]
    keys = sorted({key_of(r) for r in whole})
    opens = {}
    for r in whole:
        if r.get("event") == "open":
            opens[key_of(r)] = opens.get(key_of(r), 0) + 1
    coord_clocks = {view.cclock}
    naming = [eid(r) for r in recs if isinstance(r, dict)
              and any(c in s for s in strings({k: v for k, v in r.items() if k != "clock_id"}) for c in coord_clocks)]
    return {"journal": f"journals/{name}", "clock_id": recs[0].get("clock_id"),
            "check_journal": {"refused_as_journal": joined, "findings": fnd.items, "sequence_issues": issues,
                              "schema_refused_records": len(refused), "records": len(recs),
                              "start_record": None if start is None else eid(start)},
            "keys": {"records_with_keys": len(keyed), "records_with_five_keys": len(whole),
                     "records_with_partial_keys": len(keyed) - len(whole), "tasks": len(keys),
                     "every_task_one_open": all(opens.get(k) == 1 for k in keys),
                     "tasks_declared": sum(k in view.decl for k in keys),
                     "tasks_not_declared": [list(k) for k in keys if k not in view.decl]},
            "records_naming_coordinator": naming,
            # fnd.items already holds one "sequence" finding for the issues and one "schema" finding per refused record
            "own_findings": len(fnd.items) + (joined is not None)}


def classify_finding(f, view: Runview, rclock) -> str:
    e = f.get("event_id")
    if e is None:
        return "recipient_own"
    c = e.rsplit(":", 1)[0]
    if c == view.cclock:
        return "coordinator_binding"
    if c == rclock:
        return "recipient_own"
    return "other_process"


def journals_section(view: Runview, ev, refusal) -> list:
    out = []
    by_ceid = {eid(r): r for r in view.co}
    for name in sorted(view.rjournals):
        recs = view.rjournals[name]
        x = own_check(name, recs, view)
        rclock = x["clock_id"]
        blocks = sorted({view.ctl.get(r.get("block")) for r in recs if isinstance(r, dict)
                         and r.get("event") == "open"} - {None})
        x["blocks"] = blocks
        if ev is None:
            x["attached_findings"] = None
            x["attached_note"] = f"the base refused the run ({refusal['text']}); no finding is attached to a clock"
        else:
            att = []
            for f in ev["integrity"]["failures"]:
                if f.get("clock_id") != rclock:
                    continue
                cls = classify_finding(f, view, rclock)
                trig = by_ceid.get(f.get("event_id"))
                att.append({"kind": f["kind"], "event_id": f.get("event_id"), "detail": f.get("detail"),
                            "triggering_record": None if trig is None else trig.get("event"), "class": cls})
            x["attached_findings"] = att
            x["attached_counts"] = {c: sum(a["class"] == c for a in att)
                                    for c in ("coordinator_binding", "recipient_own", "other_process")}
            x["in_journals_without_integrity"] = rclock in ev["integrity"]["journals_without_integrity"]
        out.append(x)
    return out


def marks(view: Runview, k) -> dict | None:
    name, recs = view.recipient_of_task(k)
    if recs is None:
        return None
    mine = sorted((r for r in recs if isinstance(r, dict) and key_of(r) == k), key=lambda r: r["seq"])
    op = next(r for r in mine if r.get("event") == "open")
    return {"journal": name, "records": [[r.get("event"), r.get("part"), r.get("tick"), r.get("status"), r.get("reason")]
                                         for r in mine],
            "times_ns": [r["mono_ns"] - op["mono_ns"] for r in mine]}


def compare_marks(a, b) -> dict:
    if a["records"] != b["records"]:
        return {"records_equal": False, "records": len(a["records"]), "against_records": len(b["records"]),
                "within_tolerance": False}
    d = [abs(x - y) for x, y in zip(a["times_ns"], b["times_ns"])]
    m = max(d) if d else 0
    return {"records_equal": True, "records": len(a["records"]), "max_abs_dt_ns": m,
            "max_abs_dt_ms": round(m / 1e6, 3), "tolerance_ns": TOL_NS, "within_tolerance": m <= TOL_NS}


def role(view: Runview, b, side) -> str:
    owner = view.owner.get(b)
    k = view.task_of[(b, side)]
    if owner is None:
        return "none"
    return "owner" if k[3] == owner else "neighbour"


def primary_section(view: Runview, pairs: dict, owner_override=None) -> list:
    out = []
    for ctl, (control, ref) in pairs.items():
        b = view.block_of[ctl]
        for side in SIDES:
            k = view.task_of[(b, side)]
            mk = marks(view, k)
            row = {"control": ctl, "label": LABEL[side], "role": (owner_override or {}).get((ctl, side)) or role(view, b, side),
                   "records": len(mk["records"]), "against": {}}
            for other in (control, ref):
                if other is None:
                    continue
                ko = view.task_of[(view.block_of[other], side)]
                row["against"][other] = compare_marks(mk, marks(view, ko))
            row["equal_to_all"] = all(x["records_equal"] and x["within_tolerance"] for x in row["against"].values())
            out.append(row)
    return out


# ------------------------------------------------------------------ (b) stored run, (c) invented journals

def states(res) -> dict:
    return {(t["control"], t["label"]): t["state"] for t in res["v36"]["tasks"]}


def ref_rows(res) -> dict:
    return {(r["control"], r["label"]): r["differing"] for r in res["v36"]["comparison"]["rows"]}


def stored_fields(run, view: Runview, pairs: dict, owner_override=None) -> list:
    passes, res1, _, resf, _ = F.fixpoint(run, "identity")
    s1, sf = states(res1), states(resf)
    r1, rf = ref_rows(res1), ref_rows(resf)
    out = []
    for ctl in pairs:
        b = view.block_of[ctl]
        for side in SIDES:
            lab = LABEL[side]
            ch = [f for f in V36.compare_states(sf[(ctl, lab)], s1[(ctl, lab)])["differing"] if f in INDEPENDENT]
            out.append({"control": ctl, "label": lab,
                        "role": (owner_override or {}).get((ctl, side)) or role(view, b, side),
                        "changed_final_vs_pass1": ch,
                        "differing_vs_reference_pass1": [f for f in r1.get((ctl, lab), []) if f in INDEPENDENT],
                        "differing_vs_reference_final": [f for f in rf.get((ctl, lab), []) if f in INDEPENDENT],
                        "outcome_pass1": s1[(ctl, lab)]["outcome"], "outcome_final": sf[(ctl, lab)]["outcome"]})
    return out


def invented_fields() -> dict:
    import test_stand_controls_v35 as T35  # noqa: E402  (renumber_coordinator, reseal)
    import test_stand_controls_v37 as T37  # noqa: E402  (block, refer)
    out = {}
    for placement, (owner_side, after) in {"F": ("additional", False), "G": ("regular", True)}.items():
        j, ids = T37.block()
        nb_side = "regular" if owner_side == "additional" else "additional"
        T37.refer(j, ids[owner_side]["task"], ids[nb_side]["task"], after_neighbour=after)
        gone = copy.deepcopy(j)
        co = gone["coordinator.jsonl"]
        co[:] = [r for r in co if not (r["event"] == "coverage_confirmed" and r["task"] == ids[owner_side]["task"])]
        T35.renumber_coordinator(co)
        T35.reseal(co)
        rows = {}
        res = {}
        for what, jj in (("present", j), ("removed", gone)):
            run = F.Run(f"invented_{placement}_{what}", "copy", journals=jj)
            passes, r1, _, rf, _ = F.fixpoint(run, "identity")
            res[what] = {"pass1": states_by_side(r1), "final": states_by_side(rf), "passes": len(passes)}
        for side, rl in ((owner_side, "owner"), (nb_side, "neighbour")):
            fin = [f for f in V36.compare_states(res["present"]["final"][side], res["removed"]["final"][side])["differing"]
                   if f in INDEPENDENT]
            old = [f for f in V36.compare_states(res["present"]["pass1"][side], res["removed"]["pass1"][side])["differing"]
                   if f in INDEPENDENT]
            rows[rl] = {"label": LABEL[side], "differing_present_vs_removed_final": fin,
                        "differing_present_vs_removed_pass1": old,
                        "outcome_present_final": res["present"]["final"][side]["outcome"],
                        "outcome_removed_final": res["removed"]["final"][side]["outcome"]}
        out[placement] = {"owner_label": LABEL[owner_side], "owner_record_after_neighbour": after,
                          "passes_present": res["present"]["passes"], "passes_removed": res["removed"]["passes"],
                          "sides": rows}
    return out


def states_by_side(res) -> dict:
    return {t["side"]: t["state"] for t in res["v36"]["tasks"]}


# ------------------------------------------------------------------ assembly

def build() -> dict:
    a = code_reading()
    dep = set(a["dependent"])
    runs = {}
    b_rows = []
    for rel, pairs in ((BIND, PAIRS_BIND), (UNDET, PAIRS_UNDET)):
        evdir = STAND / rel
        journals = V36.M.load_dir(evdir)[0]
        view = Runview(rel, journals)
        try:
            ev, refusal = V36.evaluate_dir(evdir), None
        except (V36.Refused, V36.M.JoinError) as exc:
            ev, refusal = None, {"kind": type(exc).__name__, "text": str(exc)}
        sec = {"recipient_journals": journals_section(view, ev, refusal),
               "primary_marks": primary_section(view, pairs)}
        if ev is not None:
            sec["fields13_stored"] = stored_fields(F.Run(rel, "v37", evdir=evdir), view, pairs)
            b_rows += [dict(r, run=rel) for r in sec["fields13_stored"]]
        else:
            sec["fields13_stored"] = None
            sec["fields13_note"] = "the base refused the run: no field is computed under either rule (read refusal)"
        runs[rel] = sec
    j = F.s4_copy()
    view = Runview(F.S4_NAME, j)
    s4_roles = {("S4", "regular"): "owner", ("S4", "additional"): "neighbour"}
    ev = V36.evaluate_journals_v36(copy.deepcopy(j))
    sec = {"construction": F.S4_CONSTRUCTION, "recipient_journals": journals_section(view, ev, None),
           "primary_marks": primary_section(view, PAIRS_S4, s4_roles),
           "fields13_stored": stored_fields(F.Run(F.S4_NAME, "copy", journals=j), view, PAIRS_S4, s4_roles)}
    b_rows += [dict(r, run=F.S4_NAME) for r in sec["fields13_stored"]]
    runs[F.S4_NAME] = sec
    c = invented_fields()
    # agreement of (a), (b), (c), per side
    b_by_role = {}
    for r in b_rows:
        if r["role"] in ("owner", "neighbour"):
            b_by_role.setdefault(r["role"], set()).add(tuple(sorted(r["changed_final_vs_pass1"])))
    c_by_role = {}
    for pl in c.values():
        for rl, x in pl["sides"].items():
            c_by_role.setdefault(rl, set()).add(tuple(sorted(x["differing_present_vs_removed_final"])))
    agreement = {}
    for rl in ("owner", "neighbour"):
        bs, cs = b_by_role.get(rl, set()), c_by_role.get(rl, set())
        agreement[rl] = {"a_dependent": sorted(dep),
                         "b_changed": [list(x) for x in sorted(bs)], "c_differing": [list(x) for x in sorted(cs)],
                         "a_b_agree": bs == {tuple(sorted(dep))}, "a_c_agree": cs == {tuple(sorted(dep))},
                         "computed_without_disputed_reference": [f for f in INDEPENDENT if f not in dep],
                         "independence_not_confirmed": [f for f in INDEPENDENT if f in dep]}
    agreement["all_agree"] = all(agreement[rl]["a_b_agree"] and agreement[rl]["a_c_agree"]
                                 for rl in ("owner", "neighbour"))
    return {"format": FORMAT, "evidence_kind": F.EVIDENCE,
            "program": {"name": "primary73.py", "sha256": sha(Path(__file__).read_bytes())},
            "final73": {"name": "final73.py", "sha256": F.program_sha256()},
            "frozen_programs_sha256": F.frozen_sha256(),
            "tolerance_ns": TOL_NS, "independent_fields": list(INDEPENDENT),
            "runs": runs, "fields13": {"a_code_reading": a, "b_stored": b_rows, "c_invented": c,
                                       "agreement": agreement}}


def dumps(res: dict) -> str:
    return json.dumps(res, ensure_ascii=False, sort_keys=True, indent=1) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    text = dumps(build())
    if a.write:
        OUT.parent.mkdir(exist_ok=True)
        with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    elif a.check:
        same = OUT.is_file() and OUT.read_bytes() == text.encode("utf-8")
        print(f"{'same' if same else 'DIFFERS'}: {OUT.name}")
        return 0 if same else 1
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
