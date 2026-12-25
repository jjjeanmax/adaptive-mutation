"""The reference of the checker for the diagnostic mode Д (pilot 76, PILOT76.md, sec. 3; Codex message 78).

    python -X utf8 -B reference_v38.py RUN_DIR [--out RESULT.json]      (RUN_DIR: one run of coordinator_v38)

Rule (per task, on the snapshot observe taken for the decision): active iff the task's prefix holds a probe record and
fewer than three parts were accepted (distinct part numbers among its part records), otherwise quiet.  On the plan of
the pilot the snapshot of A holds two parts and no probe, of a running B a probe and two parts, of a completed B a probe
and three parts; no part is repeated before the decision, so the number of accepted parts equals the number of part
records (the wording of PILOT76.md, sec. 3).  'active' names the target pattern of behaviour, not an unfinished task:
A, still running at the decision but without a probe, is quiet.  This is a conditional role of the scenario (Codex
message 78), not an observation of a phase: the reference is a function of the package on this plan, so comparing Ф
with Д shows only whether a mapping reproduces this rule.

The reference is not part of the decision package and never reaches the forecaster, the estimator or the modes К, П,
Ф.  In stage 1 the coordinator gives the controller the reference of its closed plan (planned_reference: A quiet,
B running active, B completed quiet) in the field diagnostic_reference, outside the package; it is the phase input of
Д only.  This program, run by the checker after the run, recomputes the reference from the recipient journal and
compares:
  per block   the package recorded in the controller's decision against the snapshot recomputed from the recipient
              journal (adapter_v38.snapshot_of, records with a seq below the observe record) and against the observe
              record itself; keys mapped to tasks by the coordinator's closed table (declare: key, side, template)
  per task    reference (the rule above, from the journal) against diagnostic_reference; the closed-table form of
              PILOT76.md, sec. 3 (A quiet; B active iff no part-3 record of B has a seq below the observe record) as a
              cross-check; the decision of Д from the recorded forecast and the reference (loop_v35.decide,
              reference_phase) against the shadow decision of Д in the decision record (stage 1) - for the blocks of
              stage 2 the decision of Д is computed here only
Exit 0: every comparison agrees; 1: a difference (listed); 2: the run cannot be read (Refused).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import adapter_v38 as AD  # noqa: E402  (load_v38, snapshot_of)
import loop_v35 as LP  # noqa: E402  (decide; unchanged)

RULE = ("active iff the task's prefix in the observe snapshot of the decision holds a probe and fewer than three "
        "accepted parts (distinct part numbers of its part records); otherwise quiet. A continuing A without a probe "
        "is quiet: a conditional role of the scenario (Codex message 78)")
PLANNED = {"A": "quiet", "B_running": "active", "B_completed": "quiet"}
SIDE_OF = {"regular": "A", "additional": "B"}


def explain(records: list) -> dict:
    """The reference of one task from the records of its prefix ({seq, event, tick, part, status, payload_bytes})."""
    probes = sum(1 for r in records if r.get("event") == "probe")
    parts = sorted({r.get("part") for r in records if r.get("event") == "part" and r.get("part") in (1, 2, 3)})
    part_records = sum(1 for r in records if r.get("event") == "part")
    label = "active" if probes > 0 and len(parts) < 3 else "quiet"
    return {"label": label, "probes": probes, "parts_accepted": len(parts), "part_records": part_records}


def label_of(records: list) -> str:
    return explain(records)["label"]


def labels_of_package(pkg: dict) -> dict:
    """{key: reference} of every task of a decision package."""
    return {t["key"]: label_of(t.get("records") or []) for t in pkg["tasks"]}


def planned_reference(template: str) -> str:
    """The reference the closed plan gives a task of this template (the diagnostic_reference of stage 1)."""
    return PLANNED[template]


def closed_table_label(side: str, recipient_recs: list, key5: tuple, observe_seq: int) -> str:
    """PILOT76.md, sec. 3 (Эталон у проверяющего): A quiet; B active iff no part record of B with part 3 has a seq
    below the observe record."""
    if side == "A":
        return "quiet"
    done = any(isinstance(r, dict) and r.get("event") == "part" and r.get("part") == 3 and r.get("seq", 0) < observe_seq
               and tuple(r.get(k) for k in AD.KEY) == key5 for r in recipient_recs)
    return "quiet" if done else "active"


def _one(items: dict, what: str):
    if len(items) != 1:
        raise AD.Refused(f"exactly one {what} journal is required, found {len(items)}")
    return next(iter(items.values()))


def check_run(rundir) -> dict:
    loaded = AD.load_v38(rundir)
    coord = _one(AD.records_of(loaded, "coordinator"), "coordinator")
    rec = _one(AD.records_of(loaded, "recipient"), "recipient")
    ctrl = _one(AD.records_of(loaded, "controller"), "controller")
    decl = {r["key"]: r for r in coord if r.get("event") == "declare" and "key" in r}
    blocks = {r["block"]: r for r in coord if r.get("event") == "declare_block"}
    observes = {r.get("observe_id"): r for r in rec if r.get("event") == "observe"}
    rows, diffs = [], []
    for d in (r for r in ctrl if r.get("event") == "decision"):
        pkg, b = d["package"], d["block"]
        info = blocks.get(b, {})
        o = observes.get((pkg.get("observe") or {}).get("observe_id"))
        row = {"block": b, "control": info.get("control"), "pilot_mode": d.get("pilot_mode"), "stage": d.get("stage"),
               "decision_id": d.get("decision_id"), "observe_found": o is not None, "tasks": {}}
        snap = {} if o is None else {(t["session"], t["task"], t["operation"]): t["records"]
                                     for t in AD.snapshot_of(rec, d["run_id"], b, o["seq"])}
        stored = {} if o is None else {(t["session"], t["task"], t["operation"]): t["records"] for t in o["tasks"]}
        value = (pkg.get("forecast") or {}).get("value_permille")
        shadow_d = next((s for s in d.get("shadow") or [] if s.get("mode") == "D"), None)
        for t in pkg["tasks"]:
            k = t["key"]
            de = decl.get(k)
            if de is None:
                diffs.append({"block": b, "key": k, "check": "key in the closed table", "got": None})
                continue
            k3 = (de["session"], de["task"], de["operation"])
            journal = snap.get(k3)
            side = SIDE_OF.get(de.get("side"))
            ref = None if journal is None else label_of(journal)
            x = {"side": side, "template": de.get("template"),
                 "package_equals_journal_snapshot": journal is not None and t.get("records") == journal,
                 "package_equals_observe_record": stored.get(k3) == t.get("records"),
                 "reference": ref, "explain": None if journal is None else explain(journal),
                 "reference_from_package": label_of(t.get("records") or []),
                 "diagnostic_reference": (d.get("diagnostic_reference") or {}).get(k),
                 "planned_reference": PLANNED.get(de.get("template")),
                 "closed_table": None if o is None else closed_table_label(
                     side, rec, tuple(de[f] for f in AD.KEY), o["seq"]),
                 "d_action_from_reference": None if ref is None or type(value) is not int
                 else LP.decide("reference_phase", value, ref)}
            sd = None if shadow_d is None else next((a for a in shadow_d["actions"] if a["key"] == k), None)
            x["d_shadow_action"] = None if sd is None else sd["action"]
            checks = {"package_equals_journal_snapshot": (x["package_equals_journal_snapshot"], True),
                      "package_equals_observe_record": (x["package_equals_observe_record"], True),
                      "closed_table": (x["closed_table"], ref)}
            if d.get("stage") == 1:
                checks["diagnostic_reference"] = (x["diagnostic_reference"], ref)
                checks["d_shadow_action"] = (x["d_shadow_action"], x["d_action_from_reference"])
            x["agrees"] = all(got == want for got, want in checks.values())
            for name, (got, want) in checks.items():
                if got != want:
                    diffs.append({"block": b, "control": info.get("control"), "key": k, "side": side, "check": name,
                                  "got": got, "expected": want})
            row["tasks"][k] = x
        rows.append(row)
    return {"format": "reference-v38", "rule": RULE, "planned": PLANNED,
            "evidence_kind": "проверка программ на одном компьютере через 127.0.0.1, не опыт",
            "decisions": len(rows), "blocks": rows, "differences": diffs, "agrees": not diffs}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="reference_v38")
    ap.add_argument("run_dir")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        res = check_run(Path(a.run_dir))
    except (AD.Refused, OSError, KeyError, ValueError) as exc:
        print(f"REFUSED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(res, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    if a.out:
        with open(a.out, "x", encoding="utf-8", newline="\n") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0 if res["agrees"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
