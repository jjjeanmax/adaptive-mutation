"""Negative controls on COPIES of the journals of a version-3.1 controls run (messages 26 and 28).

    python -X utf8 -B tamper_v3.py <controls-3500 evidence dir> <new output dir>

(a)  C1: the meter record of the injected exceedance (the delayed non-planned request of the
     additional side) gets latency_ns = 0 and violation = false; nothing else changes.
(b)  As (a), and the event type 'part' of the third matching part of the additional task of C1 in
     the recipient journal is replaced by the unknown type 'part_unrecognized'.
(c1) Message 28: only that recipient record of C1 changes its event type 'part' -> 'part_typo'.
(c2) Message 28: only that recipient record of C1 changes its event type 'part' -> 'heartbeat'
     (a heartbeat carrying part fields).
(d)  Message 28: C5, the meter record of the delayed planned request (order 3, slot 17) of the
     additional side gets answered_perf_ns = sent_perf_ns - 100, latency_ns = -100,
     class = 'within' and violation = false.
A program that silently skips an unknown record would see only two parts of the C1 additional task
and declare C1 a success (c1, c2); a program that trusts the recorded class would declare C5 a
success (d).  The source directory is only read.  Each variant is written to <out>/<name>
(journals/ as byte copies except the changed lines, evaluation.json from evaluate_v3.py);
<out>/tamper_results.json lists the changes, the findings and the checks.  Exit 0 only if every
check holds.  Version 3.4: blocks/ (the block files and their segments) is copied byte for byte when the
source has it, and for a stand-v3.4 source two more checks hold in every variant: every changed clock has a
boundary_digest failure (the change lies before a confirmed boundary), and the block file of the changed
block keeps the outcome recorded before the change (status final_journal_differs).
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
TYPO_TYPE = "part_typo"
VARIANTS = ("a", "b", "c1", "c2", "d")


def _rows(path: Path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").split("\n") if x.strip()]


def _line(rec: dict) -> str:
    return json.dumps(rec, ensure_ascii=False, sort_keys=True)


def _eid(r: dict) -> str:
    return f"{r['clock_id']}:{r['seq']}"


def locate(src: Path) -> dict:
    """The records named in messages 26 and 28, found from the closed table of the source run."""
    jdir = src / "journals"
    coord = _rows(jdir / "coordinator.jsonl")

    def block_of(control):
        return next(r for r in coord if r["event"] == "declare_block" and r["control"] == control)

    c1, c5 = block_of("C1"), block_of("C5")
    add1 = next(r for r in coord if r["event"] == "declare" and r["block"] == c1["block"] and r["side"] == "additional")
    delay1 = next(r for r in coord if r["event"] == "fault_injected" and r["block"] == c1["block"]
                  and r["kind"] == "service_delay")
    delay5 = next(r for r in coord if r["event"] == "fault_injected" and r["block"] == c5["block"]
                  and r["kind"] == "service_delay")
    digest3 = next(p["sha256"] for p in add1["parts"] if p["part"] == 3)
    meter1 = meter5 = part = None
    for p in sorted(jdir.glob("*.jsonl")):
        for r in _rows(p):
            if r["role"] == "meter" and r["event"] == "request" and r["request_id"] == delay1["request_id"]:
                meter1 = (p.name, r)
            if r["role"] == "meter" and r["event"] == "request" and r["request_id"] == delay5["request_id"]:
                meter5 = (p.name, r)
            if (r["role"] == "recipient" and r["event"] == "part" and r["task"] == add1["task"] and r["part"] == 3
                    and r["payload_sha256"] == digest3 and part is None):
                part = (p.name, r)
    if meter1 is None or meter5 is None or part is None:
        raise SystemExit("the C1 and C5 records named in messages 26 and 28 were not found")
    return {"meter_c1": meter1, "meter_c5": meter5, "part_c1": part}


def write_variant(src: Path, out: Path, changes: list[tuple[str, int, dict]]) -> None:
    (out / "journals").mkdir(parents=True)
    if (src / "blocks").is_dir():            # version 3.4: block files and segments, byte copies
        shutil.copytree(src / "blocks", out / "blocks")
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


def _pair(res, control):
    return next(p for p in res["pairs"] if p["control"] == control)


def checks_for(name, res, code, src_res, loc) -> list[tuple]:
    mname, mrec = loc["meter_c1"]
    pname, prec = loc["part_c1"]
    m5name, m5rec = loc["meter_c5"]
    c1, c5 = _pair(res, "C1"), _pair(res, "C5")
    fails = res["integrity"]["failures"]
    success = [p["control"] for p in res["pairs"] if p["pair_outcome"] == "success"]
    common = [("evaluator exit code 3 (integrity failures, evaluation written)", 3, code),
              ("integrity accepted", False, res["integrity"]["accepted"]),
              ("pairs declared success", [], success)]
    if name in ("a", "b"):
        recomputation = [f for f in fails if f["kind"] == "recomputation" and f["event_id"] == _eid(mrec)]
        viol = [v for v in c1["background_violations"] if v["request_id"] == mrec["request_id"]]
        out = common + [
            ("violation found from the raw marks (request id)", [mrec["request_id"]], [v["request_id"] for v in viol]),
            ("recomputed latency equals answered - sent", mrec["answered_perf_ns"] - mrec["sent_perf_ns"],
             viol[0]["latency_ns"] if viol else None),
            ("background norm of the C1 additional side", "violated", c1["background_norm_additional"]),
            ("tampered fields reported", ["latency_ns", "violation"],
             sorted(recomputation[0]["fields"]) if recomputation else []),
            ("C1 pair outcome", "not_successful" if name == "a" else "unknown", c1["pair_outcome"]),
        ]
        if name == "a":
            out = out + [("C1 additional outcome (recipient journal untouched)", "delivered", c1["additional"])]
    else:
        out = common
    if name in ("b", "c1", "c2"):
        new_type = {"b": UNKNOWN_TYPE, "c1": TYPO_TYPE, "c2": "heartbeat"}[name]
        reason = "missing field hb" if new_type == "heartbeat" else f"unknown event type {new_type!r} for role recipient"
        schema = [f for f in fails if f["kind"] == "schema" and f["event_id"] == _eid(prec)]
        acks = [f for f in fails if f["kind"] == "acknowledgement" and _eid(prec) in f["detail"]]
        delivered_on_clock = [f"{t['control']}/{t['side']}" for t in res["tasks"]
                              if t.get("recipient_clock_id") == prec["clock_id"] and t["outcome"] == "delivered"]
        out += [("record refused by the schema check", [reason], [f["detail"] for f in schema]),
                ("C1 additional outcome", "unknown", c1["additional"]),
                ("tasks declared delivered on the tampered recipient clock", [], delivered_on_clock)]
        if name != "b":
            out += [("client acknowledgement names a record that is no longer a valid part", 1, len(acks)),
                    ("C1 pair outcome", "unknown", c1["pair_outcome"]),
                    ("C1 pair outcome of the source run", "not_successful", _pair(src_res, "C1")["pair_outcome"])]
    if res.get("version") == "stand-v3.4":
        changed = sorted({_eid(r).rsplit(":", 1)[0] for r in ([mrec, prec] if name == "b" else
                                                            [mrec] if name == "a" else
                                                            [prec] if name in ("c1", "c2") else [m5rec])})
        digest = sorted({f["clock_id"] for f in fails if f["kind"] == "boundary_digest"})
        ctl = "C5" if name == "d" else "C1"
        p, sp = _pair(res, ctl), _pair(src_res, ctl)
        out += [("boundary_digest on every changed clock (the change lies before a confirmed boundary)", changed,
                 digest),
                (f"block file of {ctl} keeps the outcome recorded before the change",
                 ["final_journal_differs", sp["pair_outcome_prefix"]],
                 [p.get("block_file_status"), p.get("pair_outcome_block_file")])]
    if name == "d":
        unused = [u for u in res["integrity"]["meter_records_not_used"] if u["event_id"] == _eid(m5rec)]
        rec = [f for f in fails if f["kind"] == "recomputation" and f["event_id"] == _eid(m5rec)]
        add5 = next(t for t in res["tasks"] if t["control"] == "C5" and t["side"] == "additional")
        out += [("meter record with marks out of order is not used", 1, len(unused)),
                ("marks out of order reported", True,
                 bool(unused) and "latency_ns < 0" in unused[0]["problems"]
                 and any(x.startswith("answered_perf_ns <") for x in unused[0]["problems"])),
                ("fields reported", ["answered_perf_ns", "latency_ns"], sorted(rec[0]["fields"]) if rec else []),
                ("the planned request counts as missing", [m5rec["request_id"]], add5["norm"]["planned"]["missing"]),
                ("C5 planned norm of the additional side", "unknown", c5["planned_norm_additional"]),
                ("C5 pair outcome", "unknown", c5["pair_outcome"]),
                ("C5 pair outcome of the source run", "not_successful", _pair(src_res, "C5")["pair_outcome"])]
    return out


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
    src_res = E.evaluate_dir(src)
    mname, mrec = loc["meter_c1"]
    pname, prec = loc["part_c1"]
    m5name, m5rec = loc["meter_c5"]
    m_new = {**mrec, "latency_ns": 0, "violation": False}
    m5_new = {**m5rec, "answered_perf_ns": m5rec["sent_perf_ns"] - 100, "latency_ns": -100, "class": "within",
              "violation": False}
    originals = {_eid(mrec): mrec, _eid(prec): prec, _eid(m5rec): m5rec}
    variants = {
        "a": [(mname, mrec["seq"], m_new)],
        "b": [(mname, mrec["seq"], m_new), (pname, prec["seq"], {**prec, "event": UNKNOWN_TYPE})],
        "c1": [(pname, prec["seq"], {**prec, "event": TYPO_TYPE})],
        "c2": [(pname, prec["seq"], {**prec, "event": "heartbeat"})],
        "d": [(m5name, m5rec["seq"], m5_new)],
    }
    out.mkdir(parents=False)
    report = {"evidence_kind": src_res["evidence_kind"] + "; отрицательные контроли на копиях журналов",
              "source": E._rel(src), "source_run_id": src_res["run_id"], "variants": {}}
    ok_all = True
    for name in VARIANTS:
        changes = variants[name]
        vdir = out / name
        write_variant(src, vdir, changes)
        code, res = evaluate(vdir)
        rows = [{"check": c, "expected": e, "got": g, "ok": e == g} for c, e, g in checks_for(name, res, code, src_res, loc)]
        ok_all = ok_all and all(r["ok"] for r in rows)
        report["variants"][name] = {
            "dir": E._rel(vdir),
            "changes": [{"journal": f"journals/{j}", "event_id": f"{new['clock_id']}:{seq}",
                         "fields": {f: {"original": originals[f"{new['clock_id']}:{seq}"].get(f), "tampered": new[f]}
                                    for f in new if originals[f"{new['clock_id']}:{seq}"].get(f) != new[f]}}
                        for j, seq, new in changes],
            "evaluator_exit_code": code,
            "integrity_failures": res["integrity"]["failures"],
            "refused_records": res["integrity"]["refused_records"],
            "meter_records_not_used": res["integrity"]["meter_records_not_used"],
            "C1": {k: _pair(res, "C1")[k] for k in ("regular", "additional", "planned_norm_block", "background_norm_block",
                                                    "background_norm_additional", "pair_outcome",
                                                    "pair_outcome_before_integrity")},
            "C5": {k: _pair(res, "C5")[k] for k in ("regular", "additional", "planned_norm_block",
                                                    "planned_norm_additional", "background_norm_block", "pair_outcome",
                                                    "pair_outcome_before_integrity")},
            "C1_violation_from_raw_marks": [v for v in _pair(res, "C1")["background_violations"]
                                            if v["request_id"] == mrec["request_id"]],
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
