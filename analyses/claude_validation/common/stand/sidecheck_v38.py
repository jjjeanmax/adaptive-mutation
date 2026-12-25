"""Side check of the decision packages before the main run of pilot 76 (format stand-v3.8, stage 1; the registration
of lines and the input from the evidence of a run: stage 2, part 3).

    python -X utf8 -B sidecheck_v38.py INPUT.json [--out RESULT.json]
    python -X utf8 -B sidecheck_v38.py --evidence DIR [--out RESULT.json]

INPUT.json = {"packages": [package, ...], "sides": {key: "A" | "B"}}: the packages of the trial run and the closed table
of the coordinator (opaque key of a task in a block -> side).  --evidence DIR builds the same input from the records of
a directory of coordinator_v38 (triple-NN/ under it, or one run directory) in the frame of its plan, as evaluate_v38
does: plan.json of the directory (of the run directory for one run; its bytes and SHA-256) names the planned triples;
only the run directory triple-NN of a planned triple is read, and only when the run_start of its coordinator journal
names the SHA-256 of this plan and this triple; the packages are the field package of the records decision of the
controller journals (loop/controller-*.jsonl), the sides those of the records declare of the coordinator journals (key
-> regular A, additional B).  A planned run whose journals cannot be read, or whose run_start names another plan or
another triple, is listed and fails the check; the planned triples without a run directory (runs_absent) and the
directories triple-NN outside the plan (runs_outside_the_plan) are listed apart and give no package.  The result of
--evidence names the frame, the runs, their run kind and the number of decisions (the form of the check of the trial
run, ADDENDUM76.md, sec. 5; evaluate_v38 gives its frame to the same check and shows the result in its trial view).
Exit 0 if no field outside behaviour lets the side be predicted, 1 otherwise, 2 if the input is malformed (no
plan.json included).  The result is printed (or written with --out) as JSON.

Package (PILOT76.md, sec. 3; package_from_observe builds it from the reply of the recipient's observe):
  {"run_id", "block", "decision_id", "forecast", "observe": {clock_id, observe_id, observe_seq, snapshot_sha256,
   line_clock}, "tasks": [{"key", "records": [{seq, event, tick, part, status, payload_bytes}, ...], "lines": [{seq,
   bytes, occurred_ns, received_ns}, ...], "lines_complete", "lines_reason"}, ...]}
in the declared order of the tasks in the package; role, cell, template and reference are not in it.  lines,
lines_complete and lines_reason are the registration of the incoming lines of the task at the recipient
(recipient_v38; a snapshot without them gives lines [] and lines_complete false).

Fields outside behaviour (PILOT76.md, sec. 3) and their unit of observation:
  position      index of the task in the package                                   one per task
  open_rank     0 if the task's open record precedes the other task's open record,  one per task
                1 if it follows, none without both opens
  key_length    length of the opaque key                                            one per task
  key_form      hex32 if the key is 32 lowercase hex, else other                     one per task
  part_bytes    payload_bytes of each part record of the prefix                      one per part record
  registration  complete, or the reason why the registration of lines is not       one per task
                complete (a property of the measurement, not of the task: a side
                with complete lines more often would reach the estimator better)
For every field a table value x side (A/B) is built.  The side is predictable from a field unless the two sides have
the same distribution of its values: count_A(v) * N_B == count_B(v) * N_A for every value v (N = observations of the
side).  With one A and one B in every package this is the requirement of the pilot, an equal number of A and B at
every value; for part records, whose number is behaviour (a completed B has three), the proportions are compared.
fully_separating: every value occurs with one side only.  A key must occur once in all packages (a repeated key would
link tasks of different blocks): repeats are listed and fail the check.  Packages that do not hold exactly one task of
each side, and keys missing from the closed table, are listed and fail the check.  What the tasks do (events, ticks,
parts, statuses, number of records) is behaviour and is not judged; so are the registered lines (their number, their
bytes, the moments of their end and of their registration: the sizes of the lines of a task follow its messages and
ticks, their moments its schedule).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
SIDES = ("A", "B")
FIELDS = ("position", "open_rank", "key_length", "key_form", "part_bytes", "registration")
BEHAVIOUR = ("records", "lines")          # what the tasks do and how their lines arrived: never judged
NO_REGISTRATION = "line registration absent from the snapshot"
SIDE_OF = {"regular": "A", "additional": "B"}
EVIDENCE = "проверка программ на одном компьютере через 127.0.0.1, не опыт"
_HEX32 = re.compile(r"[0-9a-f]{32}")


def package_from_observe(run_id: str, block: str, decision_id: str, observe_reply: dict, keys: dict, order: list,
                         forecast=None) -> dict:
    """keys: task identifier -> opaque key of the coordinator for this block; order: task identifiers in the declared
    order of the package.  The records and the registered lines are those of the observe reply, unchanged."""
    by_task = {t["task"]: t for t in observe_reply["tasks"]}
    if sorted(order) != sorted(by_task) or set(keys) != set(by_task):
        raise ValueError("order and keys must name exactly the tasks of the snapshot")
    tasks = []
    for t in order:
        x = by_task[t]
        complete = x.get("lines_complete") is True and isinstance(x.get("lines"), list)
        tasks.append({"key": keys[t], "records": [dict(e) for e in x["records"]],
                      "lines": [dict(e) for e in x.get("lines") or []] if isinstance(x.get("lines"), list) else [],
                      "lines_complete": complete,
                      "lines_reason": None if complete else (x.get("lines_reason") or NO_REGISTRATION)})
    return {"run_id": run_id, "block": block, "decision_id": decision_id, "forecast": forecast,
            "observe": {**{k: observe_reply[k] for k in ("clock_id", "observe_id", "observe_seq", "snapshot_sha256")},
                        "line_clock": observe_reply.get("line_clock")},
            "tasks": tasks}


def package_sha256(pkg: dict) -> str:
    return hashlib.sha256(json.dumps(pkg, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                          .encode("utf-8")).hexdigest()


def _open_seq(task: dict):
    return next((r.get("seq") for r in task.get("records", []) if r.get("event") == "open"), None)


def observations(pkg: dict) -> list[tuple[str, str, object]]:
    """(key, field, value) of every observation of one package."""
    out = []
    tasks = pkg["tasks"]
    opens = [_open_seq(t) for t in tasks]
    for i, t in enumerate(tasks):
        key = t["key"]
        out.append((key, "position", i))
        others = [s for j, s in enumerate(opens) if j != i]
        if opens[i] is None or len(others) != 1 or others[0] is None:
            rank = "none"
        else:
            rank = 0 if opens[i] < others[0] else 1
        out.append((key, "open_rank", rank))
        out.append((key, "key_length", len(key) if type(key) is str else "none"))
        out.append((key, "key_form", "hex32" if type(key) is str and _HEX32.fullmatch(key) else "other"))
        for r in t.get("records", []):
            if r.get("event") == "part":
                out.append((key, "part_bytes", r.get("payload_bytes")))
        out.append((key, "registration", "complete" if t.get("lines_complete") is True
                    else str(t.get("lines_reason") or NO_REGISTRATION)))
    return out


def judge(table: dict) -> dict:
    """table: value -> Counter of sides.  Equal distributions of the two sides, or not."""
    n = {s: sum(c[s] for c in table.values()) for s in SIDES}
    rows = {str(v): {s: table[v][s] for s in SIDES} for v in sorted(table, key=str)}
    if not n["A"] or not n["B"]:
        return {"table": rows, "totals": n, "comparable": False, "balanced": False, "side_predictable": True,
                "fully_separating": bool(rows)}
    balanced = all(c["A"] * n["B"] == c["B"] * n["A"] for c in table.values())
    separating = all((c["A"] == 0) != (c["B"] == 0) for c in table.values())
    return {"table": rows, "totals": n, "comparable": True, "balanced": balanced, "side_predictable": not balanced,
            "fully_separating": separating}


def check(packages: list, sides: dict) -> dict:
    tables = {f: {} for f in FIELDS}
    unknown, wrong_sides = set(), []
    key_count = Counter()
    for p in packages:
        got = []
        for key, field, value in observations(p):
            side = sides.get(key)
            if side not in SIDES:
                unknown.add(str(key))
                continue
            tables[field].setdefault(value, Counter())[side] += 1
        for t in p["tasks"]:
            key_count[t["key"]] += 1
            got.append(sides.get(t["key"]))
        if sorted(got, key=str) != list(SIDES):
            wrong_sides.append({"block": p.get("block"), "sides": got})
    fields = {f: judge(tables[f]) for f in FIELDS}
    repeats = sorted(k for k, c in key_count.items() if c > 1)
    predictable = [f for f in FIELDS if fields[f]["side_predictable"]]
    return {"packages": len(packages), "fields": fields, "side_predictable_fields": predictable,
            "repeated_keys": repeats, "keys_not_in_closed_table": sorted(unknown),
            "packages_without_one_task_per_side": wrong_sides,
            "ok": not (predictable or repeats or unknown or wrong_sides)}


def _complete_records(path: Path) -> list:
    """The records of one journal: the lines up to the last LF (a torn tail is not read), each a JSON object."""
    data = Path(path).read_bytes()
    body = data[:data.rfind(b"\n") + 1]
    out = []
    for line in body.decode("utf-8").split("\n"):
        if line:
            r = json.loads(line)
            if not isinstance(r, dict):
                raise ValueError(f"{Path(path).name}: a line is not a JSON object")
            out.append(r)
    return out


def plan_frame(evdir) -> dict:
    """The frame of the evidence: plan.json of the directory, its SHA-256 and the numbers of its triples."""
    p = Path(evdir) / "plan.json"
    if not p.is_file():
        raise ValueError("no plan.json in the directory: the frame of the evidence is the plan")
    raw = p.read_bytes()
    try:
        plan = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ValueError("plan.json cannot be read") from None
    triples = plan.get("triples") if isinstance(plan, dict) else None
    if (not isinstance(plan, dict) or plan.get("format") != "plan-v38" or not isinstance(triples, list)
            or not all(isinstance(t, dict) and type(t.get("triple")) is int for t in triples)):
        raise ValueError("plan.json is not a plan of plan_v38.py")
    return {"plan_sha256": hashlib.sha256(raw).hexdigest(), "triples": sorted(t["triple"] for t in triples)}


def _triple_of_name(name: str):
    return int(name[7:]) if name.startswith("triple-") and name[7:].isdigit() else None


def input_of_evidence(evdir, frame=None) -> dict:
    """The packages and the closed table of the planned runs under evdir (see the module docstring).  frame: the
    frame of evaluate_v38 {"plan_sha256", "triples"}; default: plan.json of evdir."""
    evdir = Path(evdir)
    frame = plan_frame(evdir) if frame is None else {"plan_sha256": frame["plan_sha256"],
                                                     "triples": sorted(frame["triples"])}
    absent, outside = [], []
    if (evdir / "journals").is_dir():               # one run directory: the triple of its name or of its run_start
        rundirs = [(evdir, _triple_of_name(evdir.name))]
    else:
        planned = {f"triple-{n:02d}": n for n in frame["triples"]}
        present = {p.name for p in evdir.glob("triple-*") if p.is_dir()}
        rundirs = [(evdir / name, n) for name, n in sorted(planned.items()) if name in present]
        absent = sorted(name for name in planned if name not in present)
        outside = sorted(present - set(planned))
    runs, packages, sides = [], [], {}
    for d, n in rundirs:
        row = {"run": d.name, "run_kind": None, "execute": None, "decisions": 0, "refused": None}
        try:
            co = _complete_records(d / "journals" / "coordinator.jsonl")
            rs = next((r for r in co if r.get("event") == "run_start"), None)
            if rs is None:
                raise ValueError("no run_start in the coordinator journal")
            if rs.get("plan_sha256") != frame["plan_sha256"]:
                raise ValueError("run_start names another plan (plan_sha256)")
            if rs.get("triple") not in frame["triples"] or (n is not None and rs.get("triple") != n):
                raise ValueError("run_start names another triple")
            ctrl = [r for p in sorted((d / "loop").glob("controller-*.jsonl")) for r in _complete_records(p)]
            if not ctrl:
                raise ValueError("no controller journal")
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            row["refused"] = f"{type(exc).__name__}: {exc}"
            runs.append(row)
            continue
        row.update(run_kind=rs.get("run_kind"), execute=rs.get("execute"))
        for r in co:
            if r.get("event") == "declare" and r.get("side") in SIDE_OF and type(r.get("key")) is str:
                sides[r["key"]] = SIDE_OF[r["side"]]
        mine = [r["package"] for r in ctrl if r.get("event") == "decision" and isinstance(r.get("package"), dict)]
        row["decisions"] = len(mine)
        packages += mine
        runs.append(row)
    if not runs and not absent:
        raise ValueError("neither journals/ nor a planned triple-NN/ in the directory")
    return {"runs": runs, "packages": packages, "sides": sides,
            "frame": {**frame, "runs_absent": absent, "runs_outside_the_plan": outside}}


def check_evidence(evdir, frame=None) -> dict:
    """The side check on the packages of the planned runs under evdir; a planned run that cannot be read or names
    another plan or triple fails it; absent runs and directories outside the plan are listed apart."""
    got = input_of_evidence(evdir, frame)
    res = check(got["packages"], got["sides"])
    refused = [r["run"] for r in got["runs"] if r["refused"]]
    kinds = sorted({str(r["run_kind"]) for r in got["runs"] if not r["refused"]})
    return {"format": "sidecheck-v38", "evidence_kind": EVIDENCE, "input": "evidence", "frame": got["frame"],
            "runs": got["runs"], "run_kinds": kinds, "trial": kinds == ["trial"], "runs_refused": refused,
            "runs_absent": got["frame"]["runs_absent"], "runs_outside_the_plan": got["frame"]["runs_outside_the_plan"],
            **res, "ok": res["ok"] and not refused and bool(got["packages"])}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sidecheck_v38")
    ap.add_argument("input", nargs="?")
    ap.add_argument("--evidence")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    if (a.input is None) == (a.evidence is None):
        print("REFUSED: give INPUT.json or --evidence DIR (one of the two)", file=sys.stderr)
        return 2
    try:
        if a.evidence is not None:
            res = check_evidence(Path(a.evidence))
        else:
            doc = json.loads(Path(a.input).read_text(encoding="utf-8"))
            packages, sides = doc["packages"], doc["sides"]
            if type(packages) is not list or type(sides) is not dict:
                raise ValueError("packages must be a list and sides an object")
            res = check(packages, sides)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"REFUSED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(res, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    if a.out:
        with open(a.out, "x", encoding="utf-8", newline="\n") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
