"""The reference of every coverage confirmation at the moment of the decision (Codex message 72), stand 3.7.

    python -X utf8 -B reference_v37.py <evidence dir> [--out reference.json]

Codex (message 72): «Отдельно проверяй принадлежность самой ссылки и доступность её адресата к моменту решения».
The moment of the decision is the coordinator's record coverage_confirmed itself (one coordinator clock).  For every
such record of the run, in journal order:

* owner_by_keys: the declared task whose five keys (run_id, block, session, task, operation) the record carries,
  as its label A (side regular) or B (side additional), or null;
* named: the recipient record (recipient_clock_id, covered_seq) the record names, its event and the label of the task
  whose five keys that recipient record carries (owner_by_reference), or null when there is no such record or it
  carries no declared key;
* prior_claims: the earlier coordinator records coverage_confirmed (smaller seq) that name the same recipient record,
  each with its owner_by_keys and the time from it to this record on the coordinator clock (perf_ns of one process);
* known_before: the largest seq of the same recipient clock named by a coordinator record with a smaller seq
  (covered_seq and covering_seq of coverage_confirmed, alive_seq of alive_reply, cut_seq of a cut_ack and close_seq of a
  restart_ack of that clock); named_known_before = covered_seq <= known_before, i.e. the named record was already
  inside the recipient prefix acknowledged to the coordinator before this record was written.

Only the stored journals are read; the content of a recipient record (its keys) comes from the recipient journal
read after the run, the earlier claims from the coordinator journal alone.  Readings of different processes are not
subtracted.  Evidence kind: check of programs on one computer through 127.0.0.1, not an experiment.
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
FORMAT = "stand-v3.7-reference"
KEY = ("run_id", "block", "session", "task", "operation")
LABEL = {"regular": "A", "additional": "B"}
RULE = ("moment of the decision = the coordinator record coverage_confirmed; owner_by_keys = declared task with the "
        "same five keys; owner_by_reference = declared task with the five keys of the named recipient record "
        "(recipient_clock_id, covered_seq); prior_claims = earlier coverage_confirmed naming the same recipient record, "
        "with the coordinator-clock time to this record; known_before = largest seq of that recipient clock named by a "
        "coordinator record with a smaller seq (covered_seq, covering_seq, alive_seq, cut_seq of cut_ack, close_seq of "
        "restart_ack)")


def program_sha256() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _key(r: dict):
    return tuple(r.get(k) for k in KEY)


def _eid(r: dict) -> str:
    return f"{r.get('clock_id')}:{r.get('seq')}"


def reference_rows(journals: dict) -> dict:
    co = sorted((r for r in journals.get("coordinator.jsonl", []) if isinstance(r, dict) and type(r.get("seq")) is int),
                key=lambda r: r["seq"])
    label = {_key(r): LABEL.get(r.get("side")) for r in co if r.get("event") == "declare"}
    control = {r["block"]: r["control"] for r in co if r.get("event") == "declare_block"}
    fault = {r["block"]: r for r in co if r.get("event") == "fault_injected"}
    rec = {}
    for name, recs in journals.items():
        for r in recs:
            if isinstance(r, dict) and r.get("role") == "recipient" and type(r.get("seq")) is int:
                rec[(r["clock_id"], r["seq"])] = r
    named_by = []          # (coordinator seq, recipient clock, recipient seq) in journal order
    rows = []
    claims = {}            # (recipient clock, covered_seq) -> earlier coverage_confirmed records
    for r in co:
        ev = r.get("event")
        if ev == "coverage_confirmed":
            target = (r.get("recipient_clock_id"), r.get("covered_seq"))
            t = rec.get(target)
            known = [s for (cs, c, s) in named_by if c == target[0] and type(s) is int]
            known_before = max(known) if known else None
            prior = [{"event_id": _eid(p), "owner_by_keys": label.get(_key(p)),
                      "ms_before": round((r["perf_ns"] - p["perf_ns"]) / 1e6, 3)}
                     for p in claims.get(target, [])]
            f = fault.get(r.get("block"))
            rows.append({
                "control": control.get(r.get("block")), "event_id": _eid(r),
                "owner_by_keys": label.get(_key(r)),
                "fault_record": bool(f is not None and f.get("task") == r.get("task")
                                     and f.get("kind") in ("coverage_reference_neighbour", "coverage_owner_undetermined")),
                "named": None if t is None else {"event_id": _eid(t), "event": t.get("event"),
                                                 "owner_by_reference": label.get(_key(t))},
                "prior_claims": prior,
                "known_before": known_before,
                "named_known_before": (known_before is not None and type(target[1]) is int
                                       and target[1] <= known_before),
            })
            claims.setdefault(target, []).append(r)
            named_by.append((r["seq"], target[0], r.get("covered_seq")))
            named_by.append((r["seq"], target[0], r.get("covering_seq")))
        elif ev == "alive_reply":
            named_by.append((r["seq"], r.get("recipient_clock_id"), r.get("alive_seq")))
        elif ev == "cut_ack":
            named_by.append((r["seq"], r.get("node_clock_id"), r.get("cut_seq")))
        elif ev == "restart_ack":
            named_by.append((r["seq"], r.get("previous_clock_id"), r.get("close_seq")))
    faulty = [x for x in rows if x["fault_record"]]
    summary = {
        "coverage_confirmed": len(rows),
        "fault_records": len(faulty),
        "fault_records_owner_undetermined": sum(1 for x in faulty if x["owner_by_keys"] is None),
        "fault_records_naming_another_task": sum(1 for x in faulty if x["owner_by_keys"] is not None
                                                 and x["named"] is not None
                                                 and x["named"]["owner_by_reference"] not in (None, x["owner_by_keys"])),
        "fault_records_with_prior_claim_by_the_named_task": sum(
            1 for x in faulty if x["named"] is not None and any(
                p["owner_by_keys"] == x["named"]["owner_by_reference"] for p in x["prior_claims"])),
        "fault_records_named_known_before": sum(1 for x in faulty if x["named_known_before"]),
        "other_records_with_prior_claim": sum(1 for x in rows if not x["fault_record"] and x["prior_claims"]),
        "other_records_named_known_before": sum(1 for x in rows if not x["fault_record"] and x["named_known_before"]),
        "ms_before_of_prior_claims_on_fault_records": [p["ms_before"] for x in faulty for p in x["prior_claims"]],
    }
    return {"records": rows, "summary": summary}


def evaluate_dir(evdir) -> dict:
    evdir = Path(evdir)
    journals, _ = M.load_dir(evdir)
    co = journals.get("coordinator.jsonl", [])
    rs = next((r for r in co if isinstance(r, dict) and r.get("event") == "run_start"), {})
    return {"format": FORMAT, "label": "проверка программ на 127.0.0.1 (не опыт)", "evidence_dir": M._rel(evdir),
            "run_id": rs.get("run_id"), "program": {"name": "reference_v37.py", "sha256": program_sha256()},
            "rule": RULE, **reference_rows(journals)}


def dumps(res: dict) -> str:
    return json.dumps(res, ensure_ascii=False, sort_keys=True, indent=1) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence_dir")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        res = evaluate_dir(a.evidence_dir)
    except (OSError, ValueError, M.JoinError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    if a.out:
        out = Path(a.out)
        if out.exists():
            print(f"REFUSED: output exists: {out.name}", file=sys.stderr)
            return 2
        with open(out, "x", encoding="utf-8", newline="\n") as f:
            f.write(dumps(res))
    s = res["summary"]
    print(f"coverage_confirmed {s['coverage_confirmed']}, fault records {s['fault_records']}: naming another task "
          f"{s['fault_records_naming_another_task']}, earlier claim by the named task "
          f"{s['fault_records_with_prior_claim_by_the_named_task']} ({s['ms_before_of_prior_claims_on_fault_records']} "
          f"ms before), named record known before {s['fault_records_named_known_before']}; other records with an "
          f"earlier claim {s['other_records_with_prior_claim']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
