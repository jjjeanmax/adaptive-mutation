"""Negative controls of Codex's message 26 on COPIES of the journals of a version-3 controls run.

    python -X utf8 -B tamper_v3.py <controls-3500 evidence dir> <new output dir>

(a) In control C1, the meter record of the injected exceedance (the delayed non-planned request of
    the additional side) gets latency_ns = 0 and violation = false; nothing else changes.
(b) As (a), and additionally the event type 'part' of the third matching part of the additional
    task of C1 in the recipient journal is replaced by an unknown type.
The source directory is only read.  Each variant is written to <out>/a or <out>/b (journals/ as
byte copies except the changed lines, evaluation.json from evaluate_v3.py); <out>/tamper_results.json
lists the changes, the findings and the checks.  Expected: (a) the evaluator recomputes the latency
from sent_perf_ns and answered_perf_ns, still reports the violation, and reports latency_ns and
violation as an integrity failure; (b) in addition it refuses the changed record by the schema
check and declares neither delivery on that recipient clock nor success of any pair.
Exit 0 only if every check holds.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import evaluate_v3 as E  # noqa: E402

UNKNOWN_TYPE = "part_unrecognized"


def _rows(path: Path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").split("\n") if x.strip()]


def _line(rec: dict) -> str:
    return json.dumps(rec, ensure_ascii=False, sort_keys=True)


def locate(src: Path) -> dict:
    """The two records named in message 26, found from the closed table of the source run."""
    jdir = src / "journals"
    coord = _rows(jdir / "coordinator.jsonl")
    c1 = next(r for r in coord if r["event"] == "declare_block" and r["control"] == "C1")
    add = next(r for r in coord if r["event"] == "declare" and r["block"] == c1["block"] and r["side"] == "additional")
    delay = next(r for r in coord if r["event"] == "fault_injected" and r["block"] == c1["block"]
                 and r["kind"] == "service_delay")
    digest3 = next(p["sha256"] for p in add["parts"] if p["part"] == 3)
    meter = part = None
    for p in sorted(jdir.glob("*.jsonl")):
        rows = _rows(p)
        for r in rows:
            if r["role"] == "meter" and r["event"] == "request" and r["request_id"] == delay["request_id"]:
                meter = (p.name, r)
            if (r["role"] == "recipient" and r["event"] == "part" and r["task"] == add["task"] and r["part"] == 3
                    and r["payload_sha256"] == digest3 and part is None):
                part = (p.name, r)
    if meter is None or part is None:
        raise SystemExit("the C1 records named in message 26 were not found")
    return {"block": c1["block"], "additional_task": add["task"], "meter": meter, "part": part}


def write_variant(src: Path, out: Path, changes: list[tuple[str, int, dict]]) -> None:
    (out / "journals").mkdir(parents=True)
    for p in sorted((src / "journals").glob("*.jsonl")):
        data = p.read_bytes()
        mine = [c for c in changes if c[0] == p.name]
        if mine:
            lines = data.decode("utf-8").split("\n")
            for _, seq, new in mine:
                n = next(i for i, x in enumerate(lines) if x.strip() and json.loads(x)["seq"] == seq)
                lines[n] = _line(new)
            data = "\n".join(lines).encode("utf-8")
        (out / "journals" / p.name).write_bytes(data)


def evaluate(out: Path) -> tuple[int, dict]:
    res = E.evaluate_dir(out)
    with open(out / "evaluation.json", "x", encoding="utf-8", newline="\n") as f:
        f.write(E.dumps(res))
    return (0 if res["integrity"]["accepted"] else 3), res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("source_dir")
    ap.add_argument("out_dir")
    a = ap.parse_args(argv)
    src, out = Path(a.source_dir), Path(a.out_dir)
    if out.exists():
        print(f"REFUSED: output directory exists: {out.name}", file=sys.stderr)
        return 2
    loc = locate(src)
    mname, mrec = loc["meter"]
    pname, prec = loc["part"]
    m_new = {**mrec, "latency_ns": 0, "violation": False}
    p_new = {**prec, "event": UNKNOWN_TYPE}
    variants = {
        "a": [(mname, mrec["seq"], m_new)],
        "b": [(mname, mrec["seq"], m_new), (pname, prec["seq"], p_new)],
    }
    out.mkdir(parents=False)
    report = {"evidence_kind": E.EVIDENCE_KIND, "source": E._rel(src), "source_run_id": None, "variants": {}}
    ok_all = True
    for name, changes in variants.items():
        vdir = out / name
        write_variant(src, vdir, changes)
        code, res = evaluate(vdir)
        report["source_run_id"] = res["run_id"]
        c1 = next(p for p in res["pairs"] if p["control"] == "C1")
        rec_clock = prec["clock_id"]
        fails = res["integrity"]["failures"]
        recomputation = [f for f in fails if f["kind"] == "recomputation" and f["event_id"] == f"{mrec['clock_id']}:{mrec['seq']}"]
        schema = [f for f in fails if f["kind"] == "schema" and f["event_id"] == f"{prec['clock_id']}:{prec['seq']}"]
        viol = [v for v in c1["background_violations"] if v["request_id"] == mrec["request_id"]]
        delivered_on_clock = [f"{t['control']}/{t['side']}" for t in res["tasks"]
                              if t.get("recipient_clock_id") == rec_clock and t["outcome"] == "delivered"]
        success = [p["control"] for p in res["pairs"] if p["pair_outcome"] == "success"]
        checks = [
            ("evaluator exit code 3 (integrity failures, evaluation written)", 3, code),
            ("integrity accepted", False, res["integrity"]["accepted"]),
            ("violation found from the raw marks (request id)", [mrec["request_id"]], [v["request_id"] for v in viol]),
            ("recomputed latency equals answered - sent", mrec["answered_perf_ns"] - mrec["sent_perf_ns"],
             viol[0]["latency_ns"] if viol else None),
            ("background norm of the C1 additional side", "violated", c1["background_norm_additional"]),
            ("tampered fields reported", ["latency_ns", "violation"],
             sorted(recomputation[0]["fields"]) if recomputation else []),
            ("C1 pair outcome", "not_successful" if name == "a" else "unknown", c1["pair_outcome"]),
        ]
        if name == "b":
            checks += [
                ("record refused by the schema check", [f"unknown event type {UNKNOWN_TYPE!r} for role recipient"],
                 [f["detail"] for f in schema]),
                ("C1 additional outcome", "unknown", c1["additional"]),
                ("tasks declared delivered on the tampered recipient clock", [], delivered_on_clock),
                ("pairs declared success", [], success),
            ]
        else:
            checks += [("C1 additional outcome (recipient journal untouched)", "delivered", c1["additional"]),
                       ("pairs declared success", [], success)]
        rows = [{"check": c, "expected": e, "got": g, "ok": e == g} for c, e, g in checks]
        ok_all = ok_all and all(r["ok"] for r in rows)
        report["variants"][name] = {
            "dir": E._rel(vdir),
            "changes": [{"journal": f"journals/{j}", "event_id": f"{new['clock_id']}:{seq}",
                         "fields": {f: {"original": orig.get(f), "tampered": new[f]} for f in new
                                    if orig.get(f) != new[f]}}
                        for j, seq, new in changes
                        for orig in [mrec if j == mname and seq == mrec["seq"] else prec]],
            "evaluator_exit_code": code,
            "integrity_failures": fails,
            "refused_records": res["integrity"]["refused_records"],
            "C1": {k: c1[k] for k in ("regular", "additional", "planned_norm_block", "background_norm_block",
                                       "background_norm_additional", "pair_outcome", "pair_outcome_before_integrity")},
            "C1_violation_from_raw_marks": viol,
            "pairs": {p["control"]: p["pair_outcome"] for p in res["pairs"]},
            "checks": rows,
        }
    report["all_checks_hold"] = ok_all
    with open(out / "tamper_results.json", "x", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(report, ensure_ascii=False, indent=1, sort_keys=True) + "\n")
    for name, v in report["variants"].items():
        for r in v["checks"]:
            print(("OK  " if r["ok"] else "FAIL") + f" ({name}) {r['check']}: expected {r['expected']} got {r['got']}")
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
